#include "eloq33_emu.h"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <vector>

static bool writeWav(const std::string& path, const std::vector<int16_t>& samples, uint32_t sampleRate) {
    std::ofstream ofs(path, std::ios::binary);
    if (!ofs) return false;
    uint32_t dataBytes = (uint32_t)(samples.size() * sizeof(int16_t));
    uint32_t riffSize = 36 + dataBytes;
    uint16_t audioFmt = 1;
    uint16_t channels = 1;
    uint32_t byteRate = sampleRate * channels * 2;
    uint16_t blockAlign = channels * 2;
    uint16_t bitsPerSample = 16;
    uint32_t fmtSize = 16;

    ofs.write("RIFF", 4);
    ofs.write(reinterpret_cast<const char*>(&riffSize), 4);
    ofs.write("WAVE", 4);
    ofs.write("fmt ", 4);
    ofs.write(reinterpret_cast<const char*>(&fmtSize), 4);
    ofs.write(reinterpret_cast<const char*>(&audioFmt), 2);
    ofs.write(reinterpret_cast<const char*>(&channels), 2);
    ofs.write(reinterpret_cast<const char*>(&sampleRate), 4);
    ofs.write(reinterpret_cast<const char*>(&byteRate), 4);
    ofs.write(reinterpret_cast<const char*>(&blockAlign), 2);
    ofs.write(reinterpret_cast<const char*>(&bitsPerSample), 2);
    ofs.write("data", 4);
    ofs.write(reinterpret_cast<const char*>(&dataBytes), 4);
    ofs.write(reinterpret_cast<const char*>(samples.data()), dataBytes);
    return ofs.good();
}

int main(int argc, char** argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s <dataDir> <outWav> <text> [dialectHex] [voiceIdx]\n", argv[0]);
        return 1;
    }
    std::string dataDir = argv[1];
    std::string outWav = argv[2];
    std::string text = argv[3];
    uint32_t dialect = (argc >= 5) ? (uint32_t)strtoul(argv[4], nullptr, 0) : 0x00040000u;
    int voiceIdx = (argc >= 6) ? atoi(argv[5]) : 1;

    Eloq33Engine engine;
    auto t0 = std::chrono::steady_clock::now();
    if (!engine.initialize(dataDir)) {
        fprintf(stderr, "INIT FAILED: %s\n", engine.getLastError().c_str());
        return 2;
    }
    auto t1 = std::chrono::steady_clock::now();
    printf("Initialized Eloquence %s in %lld ms (%zu voices)\n",
           engine.getVersion().c_str(),
           (long long)std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count(),
           engine.getAvailableVoices().size());

    Eloq33SynthParams params;
    params.dialectId = dialect;
    params.voiceIndex = voiceIdx;
    params.useCustomParams = false;

    // Synthesize requested text and save WAV
    std::vector<int16_t> outSamples;
    long long firstTtfb = -1;
    auto tw0 = std::chrono::steady_clock::now();
    engine.synthesize(text, params, [&](const int16_t* s, size_t n) {
        if (firstTtfb < 0) {
            firstTtfb = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - tw0).count();
        }
        outSamples.insert(outSamples.end(), s, s + n);
        return true;
    });
    long long twDur = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - tw0).count();
    writeWav(outWav, outSamples, 11025);
    printf("WAV '%s' -> %zu samples (%.2fs) | ttfb=%lld ms | total=%lld ms\n",
           outWav.c_str(), outSamples.size(), outSamples.size() / 11025.0, firstTtfb, twDur);
    fflush(stdout);

    // Rate + latency benchmark
    for (float r : {1.0f, 2.0f, 2.4f}) {
        params.rateScale = r;
        size_t total = 0;
        long long ttfb = -1;
        auto ts = std::chrono::steady_clock::now();
        engine.synthesize("Einstellungen und Barrierefreiheit.", params,
            [&](const int16_t*, size_t count) {
                if (ttfb < 0) {
                    ttfb = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - ts).count();
                }
                total += count;
                return true;
            });
        long long dur = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - ts).count();
        printf("rate=%.1fx -> samples=%5zu (%.2fs) | ttfb=%3lld ms | total=%3lld ms\n",
               r, total, total / 11025.0, ttfb, dur);
        fflush(stdout);
    }

    // Abort benchmark
    params.rateScale = 2.4f;
    size_t abortSamples = 0;
    auto ts = std::chrono::steady_clock::now();
    engine.synthesize("Dies ist ein sehr langer Satz, der sofort nach dem ersten Block abgebrochen werden soll.", params,
        [&](const int16_t*, size_t count) {
            abortSamples += count;
            return false;
        });
    long long abortDur = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - ts).count();
    printf("ABORT -> samples=%zu in %lld ms\n", abortSamples, abortDur);

    // Post-abort utterance
    size_t afterSamples = 0;
    long long afterTtfb = -1;
    auto ts2 = std::chrono::steady_clock::now();
    engine.synthesize("Hallo!", params,
        [&](const int16_t*, size_t count) {
            if (afterTtfb < 0) {
                afterTtfb = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - ts2).count();
            }
            afterSamples += count;
            return true;
        });
    long long afterDur = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - ts2).count();
    printf("POST-ABORT -> samples=%zu | ttfb=%lld ms | total=%lld ms\n", afterSamples, afterTtfb, afterDur);

    engine.shutdown();
    return 0;
}
