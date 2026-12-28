#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

struct Eloq33VoiceInfo {
    uint32_t dialectId;       // e.g. 0x00040000 for German
    int voiceIndex;           // 1..8
    std::string langKey;      // "4"
    std::string dialectKey;   // "0"
    std::string bcp47;        // "de-DE"
    std::string langName;     // "German"
    std::string voiceName;    // "Steffen", "Brigitte", ...
    std::string synFile;      // "deu.syn"
    int headSize = 50;
    int pitch = 65;
    int pitchFluctuation = 34;
    int roughness = 0;
    int breathiness = 30;
    int speed = 50;
    int volume = 92;
};

struct Eloq33SynthParams {
    uint32_t dialectId = 0x00040000; // German default
    int voiceIndex = 1;              // 1..8 (1 = Steffen/Wade/etc.)
    int speed = 50;                  // 0..100 (ECI speed: 50 is normal)
    int pitch = 65;                  // 0..100 (ECI pitch baseline)
    int pitchFluctuation = 34;       // 0..100
    int roughness = 0;               // 0..100
    int breathiness = 30;            // 0..100
    int headSize = 50;               // 0..100
    int volume = 92;                 // 0..100
    int sampleRateCode = 1;          // 0=8000, 1=11025, 2=22050 (Eloq 3.3 native is 11025)
    bool useCustomParams = false;    // if false, use voice preset's headSize/pitch/etc. and only apply speed/pitch scale
    float rateScale = 1.0f;          // 1.0 = default speed
    float pitchScale = 1.0f;         // 1.0 = default pitch
};

class Eloq33Engine {
public:
    Eloq33Engine();
    ~Eloq33Engine();

    Eloq33Engine(const Eloq33Engine&) = delete;
    Eloq33Engine& operator=(const Eloq33Engine&) = delete;

    // Initialize the x86 emulator, load cw3220mt.dll + eci32d.dll, and register .syn languages
    // found in baseDir and optional extraSynDirs (for user-imported voice folders).
    bool initialize(const std::string& baseDir,
                    const std::vector<std::string>& extraSynDirs = {});

    void shutdown();

    bool isInitialized() const;
    std::string getVersion() const;
    std::string getLastError() const;

    std::vector<Eloq33VoiceInfo> getAvailableVoices() const;

    // Synthesize text into 16-bit signed mono PCM samples (11025 Hz).
    // Calls onChunk(samples, sampleCount) as buffers arrive; return false from onChunk to abort.
    bool synthesize(const std::string& textUtf8,
                    const Eloq33SynthParams& params,
                    const std::function<bool(const int16_t*, size_t)>& onChunk);

    void requestStop();

private:
    struct Impl;
    Impl* impl_;
};
