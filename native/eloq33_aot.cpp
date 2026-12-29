#include "eloq33_emu.h"
#include "eloq33_reg_data.h"
#include "aot_cpu.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <sys/stat.h>
#include <thread>
#include <unordered_map>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <io.h>
static inline int host_open(const char* p, int f, int m) { return _open(p, f, m); }
static inline int host_read(int fd, void* b, unsigned n) { return _read(fd, b, n); }
static inline int host_write(int fd, const void* b, unsigned n) { return _write(fd, b, n); }
static inline int host_close(int fd) { return _close(fd); }
static inline long host_lseek(int fd, long off, int w) { return _lseek(fd, off, w); }
#ifndef O_RDONLY
#define O_RDONLY _O_RDONLY
#define O_WRONLY _O_WRONLY
#define O_RDWR   _O_RDWR
#define O_CREAT  _O_CREAT
#define O_TRUNC  _O_TRUNC
#define O_EXCL   _O_EXCL
#endif
#ifndef O_BINARY
#define O_BINARY _O_BINARY
#endif
#else
#include <dirent.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>
static inline int host_open(const char* p, int f, int m) { return open(p, f, m); }
static inline int host_read(int fd, void* b, unsigned n) { return (int)read(fd, b, n); }
static inline int host_write(int fd, const void* b, unsigned n) { return (int)write(fd, b, n); }
static inline int host_close(int fd) { return close(fd); }
static inline long host_lseek(int fd, long off, int w) { return (long)lseek(fd, off, w); }
#ifndef O_BINARY
#define O_BINARY 0
#endif
#endif

#ifdef __ANDROID__
#include <android/log.h>
#define ELOGI(...) __android_log_print(ANDROID_LOG_INFO, "Eloq33Aot", __VA_ARGS__)
#define ELOGW(...) __android_log_print(ANDROID_LOG_WARN, "Eloq33Aot", __VA_ARGS__)
#define ELOGE(...) __android_log_print(ANDROID_LOG_ERROR, "Eloq33Aot", __VA_ARGS__)
#else
#define ELOGI(...) do { fprintf(stderr, "[I] " __VA_ARGS__); fprintf(stderr, "\n"); } while (0)
#define ELOGW(...) do { fprintf(stderr, "[W] " __VA_ARGS__); fprintf(stderr, "\n"); } while (0)
#define ELOGE(...) do { fprintf(stderr, "[E] " __VA_ARGS__); fprintf(stderr, "\n"); } while (0)
#endif

// Lifted AOT module tables
extern "C" {
extern const AotFuncEntry k_cw3220mt_funcs[];
extern const uint32_t k_cw3220mt_func_count;
extern const AotFuncEntry k_eci32d_funcs[];
extern const uint32_t k_eci32d_func_count;
extern const AotFuncEntry k_deu_funcs[];
extern const uint32_t k_deu_func_count;
#ifdef ELOQ33_AOT_ALL_LANGS
extern const AotFuncEntry k_enu_funcs[];
extern const uint32_t k_enu_func_count;
extern const AotFuncEntry k_eng_funcs[];
extern const uint32_t k_eng_func_count;
extern const AotFuncEntry k_esp_funcs[];
extern const uint32_t k_esp_func_count;
extern const AotFuncEntry k_fra_funcs[];
extern const uint32_t k_fra_func_count;
extern const AotFuncEntry k_ita_funcs[];
extern const uint32_t k_ita_func_count;
#endif
}

namespace {

constexpr uint32_t GUEST_MIN_VALID = 0x00100000;
constexpr uint32_t GUEST_TOTAL_SZ  = 0x04000000; // 64 MB [0x00000000 .. 0x04000000)
constexpr uint32_t PEB_ADDR        = 0x00101000;
constexpr uint32_t CMDLINE_ADDR    = 0x00101400;
constexpr uint32_t ENV_ADDR        = 0x00101600;
constexpr uint32_t TEB_BASE_ADDR   = 0x00102000; // 14 TEBs * 0x1000
constexpr uint32_t THUNK_BASE      = 0x00110000;
constexpr uint32_t THUNK_END       = 0x0011FC00;
constexpr uint32_t THUNK_STRIDE    = 8;

constexpr uint32_t STACK_BASE      = 0x01800000; // 14 threads * 512 KB
constexpr uint32_t STACK_SIZE      = 0x00080000;
constexpr int      MAX_THREADS     = 14;

constexpr uint32_t HEAP_BASE       = 0x02000000;
constexpr uint32_t HEAP_SIZE       = 0x01E00000; // 30 MB VirtualAlloc arena
constexpr uint32_t PCM_BUF_ADDR    = 0x03E00000;
constexpr uint32_t PCM_BUF_SAMPLES = 256;        // ~23 ms at 11025 Hz
constexpr uint32_t TEXT_BUF_ADDR   = 0x03E10000;
constexpr uint32_t TEXT_BUF_MAX    = 0x00080000; // 512 KB text buffer
constexpr uint32_t TMP_BUF_ADDR    = 0x03E90000;

constexpr uint32_t THUNK_ECI_CALLBACK = THUNK_BASE + 1 * THUNK_STRIDE;

// Fixed load addresses matching tools/x86_to_c.py
uint32_t fixedBaseForDll(const std::string& lowerName) {
    if (lowerName == "cw3220mt.dll") return 0x00400000u;
    if (lowerName == "eci32d.dll")   return 0x00500000u;
    if (lowerName == "deu.syn")      return 0x00600000u;
    if (lowerName == "enu.syn")      return 0x00800000u;
    if (lowerName == "eng.syn")      return 0x00A00000u;
    if (lowerName == "esp.syn")      return 0x00C00000u;
    if (lowerName == "fra.syn")      return 0x00E00000u;
    if (lowerName == "ita.syn")      return 0x01000000u;
    return 0;
}

// O(1) open-addressed dispatch hash table (65536 slots = 1 MB)
constexpr uint32_t kHashBits = 16;
constexpr uint32_t kHashSize = 1u << kHashBits;
constexpr uint32_t kHashMask = kHashSize - 1;
AotFuncEntry gDispatchTable[kHashSize];
std::once_flag gDispatchInitOnce;

void insertAotTable(const AotFuncEntry* entries, uint32_t count) {
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t a = entries[i].addr;
        uint32_t idx = (a * 2654435761u) >> (32 - kHashBits);
        while (gDispatchTable[idx].addr != 0 && gDispatchTable[idx].addr != a) {
            idx = (idx + 1) & kHashMask;
        }
        gDispatchTable[idx] = entries[i];
    }
}

void ensureDispatchTableBuilt() {
    std::call_once(gDispatchInitOnce, []() {
        memset(gDispatchTable, 0, sizeof(gDispatchTable));
        insertAotTable(k_cw3220mt_funcs, k_cw3220mt_func_count);
        insertAotTable(k_eci32d_funcs, k_eci32d_func_count);
        insertAotTable(k_deu_funcs, k_deu_func_count);
#ifdef ELOQ33_AOT_ALL_LANGS
        insertAotTable(k_enu_funcs, k_enu_func_count);
        insertAotTable(k_eng_funcs, k_eng_func_count);
        insertAotTable(k_esp_funcs, k_esp_func_count);
        insertAotTable(k_fra_funcs, k_fra_func_count);
        insertAotTable(k_ita_funcs, k_ita_func_count);
#endif
    });
}

inline AotFn lookupAotFn(uint32_t addr) {
    uint32_t idx = (addr * 2654435761u) >> (32 - kHashBits);
    while (true) {
        uint32_t k = gDispatchTable[idx].addr;
        if (k == addr) return gDispatchTable[idx].fn;
        if (k == 0) return nullptr;
        idx = (idx + 1) & kHashMask;
    }
}

std::string toLower(std::string s) {
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

std::string baseName(const std::string& p) {
    size_t pos = p.find_last_of("/\\");
    return (pos == std::string::npos) ? p : p.substr(pos + 1);
}

std::string dirName(const std::string& p) {
    size_t pos = p.find_last_of("/\\");
    return (pos == std::string::npos) ? "." : p.substr(0, pos);
}

std::string utf8ToLatin1(const std::string& utf8) {
    std::string out;
    out.reserve(utf8.size());
    size_t i = 0;
    while (i < utf8.size()) {
        unsigned char c = (unsigned char)utf8[i];
        if (c < 0x80) {
            out.push_back((char)c);
            i++;
        } else if ((c & 0xE0) == 0xC0 && i + 1 < utf8.size()) {
            uint32_t cp = ((c & 0x1F) << 6) | ((unsigned char)utf8[i + 1] & 0x3F);
            // Eloquence 3.3 (especially deu.syn) does not treat Latin-1 0xA0 (NBSP) as
            // whitespace and spells adjacent words out letter-by-letter when raw 0xA0 is passed.
            if (cp == 0x00A0 || (cp >= 0x0080 && cp <= 0x009F)) out.push_back(' ');
            else if (cp == 0x00AD) { /* omit soft hyphen */ }
            else if (cp == 0x00AB || cp == 0x00BB) out.push_back('"');
            else if (cp == 0x00B4) out.push_back('\'');
            else if (cp <= 0xFF) out.push_back((char)cp);
            else out.push_back(' ');
            i += 2;
        } else if ((c & 0xF0) == 0xE0 && i + 2 < utf8.size()) {
            uint32_t cp = ((c & 0x0F) << 12) |
                          (((unsigned char)utf8[i + 1] & 0x3F) << 6) |
                          ((unsigned char)utf8[i + 2] & 0x3F);
            if ((cp >= 0x200B && cp <= 0x200F) || (cp >= 0x202A && cp <= 0x202E) ||
                cp == 0x2060 || (cp >= 0x2066 && cp <= 0x2069) || cp == 0xFEFF) {
                // Omit zero-width / bidirectional formatting controls so words are not split
            } else if (cp == 0x2013 || cp == 0x2014) out.push_back('-');
            else if (cp == 0x2018 || cp == 0x2019 || cp == 0x201A || cp == 0x2039 || cp == 0x203A) out.push_back('\'');
            else if (cp == 0x201C || cp == 0x201D || cp == 0x201E) out.push_back('"');
            else if (cp == 0x2026) out += "...";
            else if (cp == 0x20AC) out += " Euro ";
            else out.push_back(' ');
            i += 3;
        } else if ((c & 0xF8) == 0xF0 && i + 3 < utf8.size()) {
            out.push_back(' ');
            i += 4;
        } else {
            i++;
        }
    }
    return out;
}

struct LoadedModule {
    std::string nameLower;
    std::string fullPath;
    uint32_t base = 0;
    uint32_t size = 0;
    uint32_t entryPoint = 0;
    std::unordered_map<std::string, uint32_t> exportsByName;
    std::unordered_map<uint16_t, uint32_t> exportsByOrd;
    bool dllMainCalled = false;
};

struct RegValue {
    uint32_t type = 1;
    std::vector<uint8_t> data;
};

struct RegNode {
    std::map<std::string, std::unique_ptr<RegNode>> subkeys;
    std::map<std::string, std::string> origNames;
    std::map<std::string, RegValue> values;
    std::map<std::string, std::string> origValNames;
};

enum class HandleKind { None, Event, Mutex, Thread, File };

struct WinHandle {
    HandleKind kind = HandleKind::None;
    bool manualReset = false;
    bool signaled = false;
    uint32_t ownerTid = 0;
    int lockCount = 0;

    uint32_t tid = 0;
    uint32_t exitCode = 259;
    bool exited = false;
    std::thread hostThread;

    int fd = -1;
    std::string path;
};

struct AotThreadCtx {
    void* engine = nullptr;
    void (*thunkFn)(void*, AotThreadCtx*, uint32_t) = nullptr;
    int slot = -1;
    uint32_t tid = 0;
    uint32_t tebAddr = 0;
    uint32_t stackBottom = 0;
    uint32_t stackTop = 0;
    uint32_t lastError = 0;
    uint32_t tlsSlots[64] = {};
    AotCpu cpu = {};
};

struct VirtBlock {
    uint32_t base = 0;
    uint32_t size = 0;
    bool committed = false;
    bool reserved = false;
    uint32_t protect = 0x04;
};

struct WinMsg {
    uint32_t hwnd = 0;
    uint32_t msg = 0;
    uint32_t wParam = 0;
    uint32_t lParam = 0;
};

struct WinWindow {
    uint32_t hwnd = 0;
    uint32_t wndProc = 0;
    uint32_t ownerTid = 0;
    std::unordered_map<int32_t, uint32_t> longs;
};

} // namespace

struct Eloq33Engine::Impl {
    uint8_t* ram = nullptr;
    std::string baseDir;
    std::vector<std::string> searchDirs;
    std::string currentDir;
    std::string versionStr;
    std::string lastError;
    bool initialized = false;

    std::recursive_mutex loaderMtx;
    std::vector<std::unique_ptr<LoadedModule>> modules;

    std::mutex thunkMtx;
    uint32_t nextThunkId = 2;
    std::unordered_map<std::string, uint32_t> thunkAddrByKey;
    struct ThunkEntry {
        std::string dll;
        std::string func;
    };
    std::unordered_map<uint32_t, ThunkEntry> thunkByAddr;

    std::mutex vmMtx;
    std::vector<VirtBlock> vmBlocks;
    uint32_t nextVmAddr = HEAP_BASE;

    std::mutex handleMtx;
    std::mutex syncMtx;
    std::condition_variable syncCv;
    uint32_t nextHandleId = 0x100;
    std::unordered_map<uint32_t, std::shared_ptr<WinHandle>> handles;

    std::mutex csMapMtx;
    std::unordered_map<uint32_t, std::unique_ptr<std::recursive_mutex>> csMap;

    std::mutex tlsMtx;
    uint64_t tlsUsedMask = 0;

    std::mutex threadMtx;
    bool threadSlotUsed[MAX_THREADS] = {};
    uint32_t nextTid = 1001;
    std::unique_ptr<AotThreadCtx> mainThread;
    std::vector<std::shared_ptr<WinHandle>> spawnedThreads;

    std::mutex regMtx;
    RegNode regHklm;
    RegNode regHkcu;
    uint32_t nextRegHandle = 0x5000;
    std::unordered_map<uint32_t, RegNode*> regHandles;

    std::mutex winMtx;
    std::condition_variable winCv;
    std::unordered_map<std::string, uint32_t> wndClasses;
    uint32_t nextHwnd = 0x1001;
    std::unordered_map<uint32_t, WinWindow> windows;
    std::unordered_map<uint32_t, std::vector<WinMsg>> msgQueues;

    uint32_t eciHandle = 0;
    uint32_t fnEciVersion = 0;
    uint32_t fnEciNew = 0;
    uint32_t fnEciDelete = 0;
    uint32_t fnEciReset = 0;
    uint32_t fnEciStop = 0;
    uint32_t fnEciAddText = 0;
    uint32_t fnEciSynthesize = 0;
    uint32_t fnEciSynchronize = 0;
    uint32_t fnEciSetParam = 0;
    uint32_t fnEciGetParam = 0;
    uint32_t fnEciSetVoiceParam = 0;
    uint32_t fnEciGetVoiceParam = 0;
    uint32_t fnEciCopyVoice = 0;
    uint32_t fnEciSetOutputBuffer = 0;
    uint32_t fnEciRegisterCallback = 0;
    uint32_t fnEciClearErrors = 0;
    uint32_t fnEciSpeaking = 0;

    std::vector<Eloq33VoiceInfo> availableVoices;
    std::mutex synthMtx;
    std::atomic<bool> stopFlag{false};
    std::function<bool(const int16_t*, size_t)> activeCallback;

    inline bool validGuest(uint32_t addr, uint32_t len = 1) const {
        if (addr < GUEST_MIN_VALID) return false;
        return ((uint64_t)addr + len) <= GUEST_TOTAL_SZ;
    }

    inline uint8_t* ptr(uint32_t addr) const {
        return ram + addr;
    }

    inline uint32_t read32(uint32_t addr) const {
        if (!validGuest(addr, 4)) return 0;
        uint32_t v;
        memcpy(&v, ram + addr, 4);
        return v;
    }

    inline uint16_t read16(uint32_t addr) const {
        if (!validGuest(addr, 2)) return 0;
        uint16_t v;
        memcpy(&v, ram + addr, 2);
        return v;
    }

    inline void write32(uint32_t addr, uint32_t v) {
        if (!validGuest(addr, 4)) return;
        memcpy(ram + addr, &v, 4);
    }

    inline void write16(uint32_t addr, uint16_t v) {
        if (!validGuest(addr, 2)) return;
        memcpy(ram + addr, &v, 2);
    }

    std::string readCString(uint32_t addr, size_t maxLen = 4096) const {
        if (!addr || !validGuest(addr, 1)) return {};
        std::string s;
        uint32_t cur = addr;
        while (s.size() < maxLen && validGuest(cur, 1)) {
            char c = (char)ram[cur++];
            if (c == '\0') break;
            s.push_back(c);
        }
        return s;
    }

    void writeCString(uint32_t addr, const std::string& s, uint32_t maxBytes) {
        if (!addr || maxBytes == 0 || !validGuest(addr, 1)) return;
        uint32_t n = (uint32_t)std::min<size_t>(s.size(), maxBytes - 1);
        if (!validGuest(addr, n + 1)) return;
        memcpy(ram + addr, s.data(), n);
        ram[addr + n] = '\0';
    }

    RegNode* getOrCreateRegPath(RegNode* root, const std::string& path, bool create) {
        RegNode* cur = root;
        size_t pos = 0;
        while (pos < path.size()) {
            size_t next = path.find('\\', pos);
            std::string part = (next == std::string::npos) ? path.substr(pos) : path.substr(pos, next - pos);
            pos = (next == std::string::npos) ? path.size() : next + 1;
            if (part.empty()) continue;
            std::string lp = toLower(part);
            auto it = cur->subkeys.find(lp);
            if (it == cur->subkeys.end()) {
                if (!create) return nullptr;
                auto node = std::make_unique<RegNode>();
                RegNode* raw = node.get();
                cur->subkeys[lp] = std::move(node);
                cur->origNames[lp] = part;
                cur = raw;
            } else {
                cur = it->second.get();
            }
        }
        return cur;
    }

    void setRegString(RegNode* node, const std::string& name, const std::string& val) {
        std::string ln = toLower(name);
        RegValue rv;
        rv.type = 1;
        rv.data.assign(val.begin(), val.end());
        rv.data.push_back(0);
        node->values[ln] = std::move(rv);
        node->origValNames[ln] = name;
    }

    void setRegBinary(RegNode* node, const std::string& name, const uint8_t* data, size_t len) {
        std::string ln = toLower(name);
        RegValue rv;
        rv.type = 3;
        rv.data.assign(data, data + len);
        node->values[ln] = std::move(rv);
        node->origValNames[ln] = name;
    }

    std::string findFileCaseInsensitive(const std::string& filename) const {
        std::string norm = filename;
        for (char& c : norm) if (c == '\\') c = '/';
        struct stat st;
        if (stat(norm.c_str(), &st) == 0 && (st.st_mode & S_IFREG)) {
            return norm;
        }
        std::string bnLower = toLower(baseName(norm));
        std::vector<std::string> dirsToCheck;
        if (norm.find('/') != std::string::npos) {
            dirsToCheck.push_back(dirName(norm));
        }
        for (const auto& d : searchDirs) dirsToCheck.push_back(d);

        for (const auto& d : dirsToCheck) {
#ifdef _WIN32
            WIN32_FIND_DATAA fd;
            std::string pat = d + "\\*";
            HANDLE h = FindFirstFileA(pat.c_str(), &fd);
            if (h == INVALID_HANDLE_VALUE) continue;
            do {
                if (toLower(fd.cFileName) == bnLower) {
                    std::string found = d + "/" + fd.cFileName;
                    FindClose(h);
                    return found;
                }
            } while (FindNextFileA(h, &fd));
            FindClose(h);
#else
            DIR* dp = opendir(d.c_str());
            if (!dp) continue;
            struct dirent* ent;
            while ((ent = readdir(dp)) != nullptr) {
                if (toLower(ent->d_name) == bnLower) {
                    std::string found = d + "/" + ent->d_name;
                    closedir(dp);
                    return found;
                }
            }
            closedir(dp);
#endif
        }
        return {};
    }

    void populateRegistryAndVoices() {
        availableVoices.clear();
        struct LangMeta {
            const char* synLower;
            const char* bcp47;
            const char* langName;
        };
        static const LangMeta kLangMetas[] = {
            {"enu.syn", "en-US", "English (US)"},
            {"eng.syn", "en-GB", "English (UK)"},
            {"esp.syn", "es-ES", "Spanish"},
            {"fra.syn", "fr-FR", "French"},
            {"deu.syn", "de-DE", "German"},
            {"ita.syn", "it-IT", "Italian"},
        };

        (void)getOrCreateRegPath(&regHklm, "Software\\IBM\\ViaVoice Outloud\\SynEngines", true);

        for (size_t i = 0; i < kEloq33RegLangCount; ++i) {
            const auto& rl = kEloq33RegLangs[i];
#ifndef ELOQ33_AOT_ALL_LANGS
            if (toLower(rl.synFile) != "deu.syn") continue;
#endif
            std::string foundPath = findFileCaseInsensitive(rl.synFile);
            if (foundPath.empty()) {
                ELOGW("Syn file not found: %s", rl.synFile);
                continue;
            }
            std::string regPath = std::string("Software\\IBM\\ViaVoice Outloud\\SynEngines\\") +
                                  rl.langKey + "\\" + rl.dialectKey;
            RegNode* node = getOrCreateRegPath(&regHklm, regPath, true);
            setRegString(node, "Path", foundPath);
            setRegString(node, "Version Number", rl.version);
            setRegString(node, "Test Phrase", rl.testPhrase);
            setRegBinary(node, "Voices", rl.voices, sizeof(rl.voices));
            setRegBinary(node, "VoiceReferences", rl.voiceRefs, sizeof(rl.voiceRefs));

            const char* bcp47 = "en-US";
            const char* langName = rl.synFile;
            for (const auto& lm : kLangMetas) {
                if (toLower(rl.synFile) == lm.synLower) {
                    bcp47 = lm.bcp47;
                    langName = lm.langName;
                    break;
                }
            }

            for (int v = 0; v < 8; ++v) {
                const uint8_t* rec = rl.voices + v * 63;
                char nameBuf[32] = {};
                memcpy(nameBuf, rec, 31);
                int32_t p[8] = {};
                memcpy(p, rec + 31, sizeof(p));
                Eloq33VoiceInfo info;
                info.dialectId = rl.dialectId;
                info.voiceIndex = v + 1;
                info.langKey = rl.langKey;
                info.dialectKey = rl.dialectKey;
                info.bcp47 = bcp47;
                info.langName = langName;
                info.voiceName = nameBuf;
                info.synFile = foundPath;
                info.headSize = p[1];
                info.pitch = p[2];
                info.pitchFluctuation = p[3];
                info.roughness = p[4];
                info.breathiness = p[5];
                info.speed = p[6];
                info.volume = p[7];
                availableVoices.push_back(std::move(info));
            }
            ELOGI("Registered AOT Eloquence 3.3 language %s (%s) -> %s",
                  langName, bcp47, foundPath.c_str());
        }
    }

    uint32_t getOrCreateThunk(const std::string& dll, const std::string& func) {
        std::lock_guard<std::mutex> lk(thunkMtx);
        std::string key = toLower(dll) + "!" + func;
        auto it = thunkAddrByKey.find(key);
        if (it != thunkAddrByKey.end()) return it->second;
        uint32_t addr = THUNK_BASE + nextThunkId * THUNK_STRIDE;
        nextThunkId++;
        thunkAddrByKey[key] = addr;
        thunkByAddr[addr] = {toLower(dll), func};
        return addr;
    }

    void initThreadCpu(AotThreadCtx* tc) {
        memset(&tc->cpu, 0, sizeof(tc->cpu));
        tc->cpu.mem = ram;
        tc->cpu.host_ctx = tc;
        tc->thunkFn = &thunkTrampoline;
        tc->cpu.fs_base = tc->tebAddr;
        fpu_init(&tc->cpu);

        memset(ptr(tc->tebAddr), 0, 0x1000);
        uint32_t borlandStackBase = tc->stackTop - 0x100;
        write32(borlandStackBase - 4, 0);
        write32(borlandStackBase - 8, 0);
        write32(tc->tebAddr + 0x00, 0xFFFFFFFFu);
        write32(tc->tebAddr + 0x04, borlandStackBase);
        write32(tc->tebAddr + 0x08, tc->stackBottom);
        write32(tc->tebAddr + 0x18, tc->tebAddr);
        write32(tc->tebAddr + 0x20, 1000);
        write32(tc->tebAddr + 0x24, tc->tid);
        write32(tc->tebAddr + 0x2C, tc->tebAddr + 0xE10);
        write32(tc->tebAddr + 0x30, PEB_ADDR);

        uint32_t initEsp = tc->stackTop - 0x200;
        tc->cpu.esp = initEsp;
        tc->cpu.ebp = initEsp;
    }

    int allocThreadSlot() {
        std::lock_guard<std::mutex> lk(threadMtx);
        for (int i = 0; i < MAX_THREADS; ++i) {
            if (!threadSlotUsed[i]) {
                threadSlotUsed[i] = true;
                return i;
            }
        }
        return -1;
    }

    void freeThreadSlot(int slot) {
        std::lock_guard<std::mutex> lk(threadMtx);
        if (slot >= 0 && slot < MAX_THREADS) threadSlotUsed[slot] = false;
    }

    uint32_t callGuest(AotThreadCtx* tc, uint32_t funcAddr,
                       const std::vector<uint32_t>& args, bool isCdecl = false) {
        uint32_t savedEsp = tc->cpu.esp;
        for (int i = (int)args.size() - 1; i >= 0; --i) {
            push32(&tc->cpu, args[i]);
        }
        push32(&tc->cpu, AOT_SENTINEL);
        tc->cpu.stop = 0;
        tc->cpu.eip = funcAddr;
        aot_dispatch(&tc->cpu, funcAddr);
        if (!tc->cpu.stop && tc->cpu.eip != AOT_SENTINEL) {
            aot_trampoline(&tc->cpu, AOT_SENTINEL, 0xFFFFFFFFu);
        }
        uint32_t ret = tc->cpu.eax;
        if (isCdecl) tc->cpu.esp = savedEsp;
        return ret;
    }

    LoadedModule* findLoadedModuleByName(const std::string& name) {
        std::string bn = toLower(baseName(name));
        for (auto& m : modules) {
            if (m->nameLower == bn) return m.get();
        }
        if (bn.find('.') == std::string::npos) {
            std::string withDll = bn + ".dll";
            for (auto& m : modules) {
                if (m->nameLower == withDll) return m.get();
            }
        }
        return nullptr;
    }

    LoadedModule* findLoadedModuleByBase(uint32_t base) {
        for (auto& m : modules) {
            if (m->base == base) return m.get();
        }
        return nullptr;
    }

    LoadedModule* loadPeDll(AotThreadCtx* tc, const std::string& pathOrName) {
        std::lock_guard<std::recursive_mutex> lk(loaderMtx);
        if (auto* existing = findLoadedModuleByName(pathOrName)) {
            return existing;
        }
        std::string hostPath = findFileCaseInsensitive(pathOrName);
        if (hostPath.empty()) {
            ELOGW("loadPeDll: file not found: %s", pathOrName.c_str());
            return nullptr;
        }
        std::string bnLower = toLower(baseName(hostPath));
        uint32_t loadBase = fixedBaseForDll(bnLower);
        if (!loadBase) {
            ELOGE("loadPeDll: no AOT fixed base for %s", bnLower.c_str());
            return nullptr;
        }

        std::ifstream ifs(hostPath, std::ios::binary | std::ios::ate);
        if (!ifs) {
            ELOGE("loadPeDll: cannot open %s", hostPath.c_str());
            return nullptr;
        }
        size_t fileSize = (size_t)ifs.tellg();
        ifs.seekg(0);
        std::vector<uint8_t> data(fileSize);
        ifs.read(reinterpret_cast<char*>(data.data()), fileSize);

        uint32_t peOff;
        memcpy(&peOff, data.data() + 0x3C, 4);
        uint16_t numSec, optSize;
        memcpy(&numSec, data.data() + peOff + 6, 2);
        memcpy(&optSize, data.data() + peOff + 20, 2);
        uint32_t optOff = peOff + 24;

        uint32_t entryRva, prefBase, imgSize, hdrSize;
        memcpy(&entryRva, data.data() + optOff + 16, 4);
        memcpy(&prefBase, data.data() + optOff + 28, 4);
        memcpy(&imgSize, data.data() + optOff + 56, 4);
        memcpy(&hdrSize, data.data() + optOff + 60, 4);

        uint32_t alignedSize = (imgSize + 0xFFFF) & ~0xFFFFu;
        memset(ptr(loadBase), 0, alignedSize);
        memcpy(ptr(loadBase), data.data(), std::min<size_t>(hdrSize, fileSize));

        uint32_t secOff = optOff + optSize;
        for (uint16_t i = 0; i < numSec; ++i) {
            uint32_t s = secOff + i * 40;
            uint32_t vSize, vAddr, rSize, rAddr;
            memcpy(&vSize, data.data() + s + 8, 4);
            memcpy(&vAddr, data.data() + s + 12, 4);
            memcpy(&rSize, data.data() + s + 16, 4);
            memcpy(&rAddr, data.data() + s + 20, 4);
            if (rSize > 0 && rAddr + rSize <= fileSize && vAddr + rSize <= alignedSize) {
                memcpy(ptr(loadBase + vAddr), data.data() + rAddr, rSize);
            }
        }

        // Apply base relocations to match fixed loadBase
        int32_t delta = (int32_t)(loadBase - prefBase);
        uint32_t relocRva, relocSize;
        memcpy(&relocRva, data.data() + optOff + 96 + 5 * 8, 4);
        memcpy(&relocSize, data.data() + optOff + 96 + 5 * 8 + 4, 4);
        if (delta != 0 && relocRva != 0 && relocSize != 0) {
            uint32_t cur = loadBase + relocRva;
            uint32_t end = cur + relocSize;
            while (cur + 8 <= end) {
                uint32_t pageRva = read32(cur);
                uint32_t blkSize = read32(cur + 4);
                if (blkSize < 8) break;
                uint32_t count = (blkSize - 8) / 2;
                for (uint32_t i = 0; i < count; ++i) {
                    uint16_t entry = read16(cur + 8 + i * 2);
                    if ((entry >> 12) == 3) {
                        uint32_t patchAddr = loadBase + pageRva + (entry & 0x0FFF);
                        write32(patchAddr, read32(patchAddr) + (uint32_t)delta);
                    }
                }
                cur += blkSize;
            }
        }

        auto mod = std::make_unique<LoadedModule>();
        mod->nameLower = bnLower;
        mod->fullPath = hostPath;
        mod->base = loadBase;
        mod->size = alignedSize;
        mod->entryPoint = entryRva ? (loadBase + entryRva) : 0;

        uint32_t expRva, expSize;
        memcpy(&expRva, data.data() + optOff + 96, 4);
        memcpy(&expSize, data.data() + optOff + 100, 4);
        if (expRva != 0 && expSize != 0) {
            uint32_t expBase = loadBase + expRva;
            uint32_t ordBase = read32(expBase + 16);
            uint32_t numFuncs = read32(expBase + 20);
            uint32_t numNames = read32(expBase + 24);
            uint32_t addrFuncs = loadBase + read32(expBase + 28);
            uint32_t addrNames = loadBase + read32(expBase + 32);
            uint32_t addrOrds = loadBase + read32(expBase + 36);
            for (uint32_t i = 0; i < numFuncs; ++i) {
                uint32_t frva = read32(addrFuncs + i * 4);
                if (frva != 0) mod->exportsByOrd[(uint16_t)(ordBase + i)] = loadBase + frva;
            }
            for (uint32_t i = 0; i < numNames; ++i) {
                uint32_t nrva = read32(addrNames + i * 4);
                uint16_t ordIdx = read16(addrOrds + i * 2);
                uint32_t frva = read32(addrFuncs + ordIdx * 4);
                std::string ename = readCString(loadBase + nrva);
                mod->exportsByName[ename] = loadBase + frva;
            }
        }

        LoadedModule* modPtr = mod.get();
        modules.push_back(std::move(mod));

        // Resolve imports
        uint32_t impRva;
        memcpy(&impRva, data.data() + optOff + 96 + 8, 4);
        if (impRva != 0) {
            uint32_t desc = loadBase + impRva;
            while (true) {
                uint32_t iltRva = read32(desc + 0);
                uint32_t nameRva = read32(desc + 12);
                uint32_t iatRva = read32(desc + 16);
                if (nameRva == 0) break;
                std::string impDll = readCString(loadBase + nameRva);
                std::string impDllLower = toLower(impDll);

                LoadedModule* depMod = nullptr;
                if (impDllLower != "kernel32.dll" && impDllLower != "advapi32.dll" &&
                    impDllLower != "user32.dll" && impDllLower != "winmm.dll" &&
                    impDllLower != "ole32.dll" && impDllLower != "comdlg32.dll" &&
                    impDllLower != "gdi32.dll" && impDllLower != "comctl32.dll") {
                    depMod = loadPeDll(tc, impDll);
                }

                uint32_t lookupRva = iltRva ? iltRva : iatRva;
                uint32_t idx = 0;
                while (true) {
                    uint32_t val = read32(loadBase + lookupRva + idx * 4);
                    if (val == 0) break;
                    uint32_t resolved = 0;
                    if (val & 0x80000000u) {
                        uint16_t ord = (uint16_t)(val & 0xFFFFu);
                        if (depMod) {
                            auto it = depMod->exportsByOrd.find(ord);
                            if (it != depMod->exportsByOrd.end()) resolved = it->second;
                        }
                        if (!resolved) resolved = getOrCreateThunk(impDllLower, "ord#" + std::to_string(ord));
                    } else {
                        std::string fname = readCString(loadBase + val + 2);
                        if (depMod) {
                            auto it = depMod->exportsByName.find(fname);
                            if (it != depMod->exportsByName.end()) resolved = it->second;
                        }
                        if (!resolved) resolved = getOrCreateThunk(impDllLower, fname);
                    }
                    write32(loadBase + iatRva + idx * 4, resolved);
                    idx++;
                }
                desc += 20;
            }
        }

        ELOGI("Loaded AOT PE %s at 0x%08x (size=0x%x, entry=0x%08x)",
              modPtr->nameLower.c_str(), modPtr->base, modPtr->size, modPtr->entryPoint);

        if (modPtr->entryPoint && !modPtr->dllMainCalled) {
            modPtr->dllMainCalled = true;
            uint32_t ok = callGuest(tc, modPtr->entryPoint, {modPtr->base, 1, 0}, false);
            ELOGI("DllMain(%s) -> %u", modPtr->nameLower.c_str(), ok);
        }
        return modPtr;
    }

    uint32_t virtualAlloc(uint32_t lpAddr, uint32_t size, uint32_t flType, uint32_t flProtect) {
        std::lock_guard<std::mutex> lk(vmMtx);
        if (size == 0) size = 4096;
        uint32_t alignedSize = (size + 0xFFF) & ~0xFFFu;
        if (lpAddr != 0) {
            uint32_t alignedAddr = lpAddr & ~0xFFFu;
            if (validGuest(alignedAddr, alignedSize)) {
                if ((flType & 0x1000) && !(flType & 0x2000)) {
                    for (auto& b : vmBlocks) {
                        if (alignedAddr >= b.base && alignedAddr + alignedSize <= b.base + b.size) {
                            b.committed = true;
                            b.protect = flProtect;
                            return alignedAddr;
                        }
                    }
                }
                return alignedAddr;
            }
            return 0;
        }
        uint32_t granSize = (alignedSize + 0xFFFF) & ~0xFFFFu;
        for (auto& b : vmBlocks) {
            if (!b.reserved && !b.committed && b.size >= granSize) {
                b.reserved = true;
                b.committed = (flType & 0x1000) != 0;
                b.protect = flProtect;
                memset(ptr(b.base), 0, b.size);
                return b.base;
            }
        }
        if (nextVmAddr + granSize > HEAP_BASE + HEAP_SIZE) {
            ELOGE("VirtualAlloc OOM requesting %u bytes", granSize);
            return 0;
        }
        uint32_t addr = nextVmAddr;
        nextVmAddr += granSize;
        memset(ptr(addr), 0, granSize);
        vmBlocks.push_back({addr, granSize, (flType & 0x1000) != 0, true, flProtect});
        return addr;
    }

    bool virtualFree(uint32_t lpAddr, uint32_t size, uint32_t freeType) {
        std::lock_guard<std::mutex> lk(vmMtx);
        (void)size;
        for (auto& b : vmBlocks) {
            if (b.base == (lpAddr & ~0xFFFu)) {
                if (freeType & 0x8000) { b.reserved = false; b.committed = false; }
                else if (freeType & 0x4000) { b.committed = false; }
                return true;
            }
        }
        return true;
    }

    uint32_t addHandle(std::shared_ptr<WinHandle> h) {
        std::lock_guard<std::mutex> lk(handleMtx);
        uint32_t id = nextHandleId;
        nextHandleId += 4;
        handles[id] = std::move(h);
        return id;
    }

    std::shared_ptr<WinHandle> getHandle(uint32_t id) {
        std::lock_guard<std::mutex> lk(handleMtx);
        auto it = handles.find(id);
        return (it == handles.end()) ? nullptr : it->second;
    }

    std::recursive_mutex& getCriticalSection(uint32_t guestCsAddr) {
        std::lock_guard<std::mutex> lk(csMapMtx);
        auto& p = csMap[guestCsAddr];
        if (!p) p = std::make_unique<std::recursive_mutex>();
        return *p;
    }

    static bool isHandleReadyLocked(const WinHandle& h, uint32_t callerTid) {
        if (h.kind == HandleKind::Event) return h.signaled;
        if (h.kind == HandleKind::Thread) return h.exited;
        if (h.kind == HandleKind::Mutex) return h.ownerTid == 0 || h.ownerTid == callerTid;
        return true;
    }

    static void acquireHandleLocked(WinHandle& h, uint32_t callerTid) {
        if (h.kind == HandleKind::Event && !h.manualReset) {
            h.signaled = false;
        } else if (h.kind == HandleKind::Mutex) {
            h.ownerTid = callerTid;
            h.lockCount++;
        }
    }

    uint32_t waitMultiple(const std::vector<uint32_t>& handleIds, bool waitAll,
                          uint32_t timeoutMs, uint32_t callerTid) {
        if (handleIds.empty()) return 0xFFFFFFFFu;
        std::vector<std::shared_ptr<WinHandle>> hs;
        hs.reserve(handleIds.size());
        for (uint32_t id : handleIds) {
            auto h = getHandle(id);
            if (!h) return 0xFFFFFFFFu;
            hs.push_back(std::move(h));
        }

        std::unique_lock<std::mutex> lk(syncMtx);
        auto tryAcquire = [&]() -> int {
            if (waitAll) {
                for (const auto& h : hs) {
                    if (!isHandleReadyLocked(*h, callerTid)) return -1;
                }
                for (auto& h : hs) acquireHandleLocked(*h, callerTid);
                return 0;
            } else {
                for (size_t i = 0; i < hs.size(); ++i) {
                    if (isHandleReadyLocked(*hs[i], callerTid)) {
                        acquireHandleLocked(*hs[i], callerTid);
                        return (int)i;
                    }
                }
                return -1;
            }
        };

        int res = tryAcquire();
        if (res >= 0) return (uint32_t)res;
        if (timeoutMs == 0) return 0x00000102u;

        if (timeoutMs == 0xFFFFFFFFu) {
            syncCv.wait(lk, [&]() { res = tryAcquire(); return res >= 0; });
            return (uint32_t)res;
        } else {
            auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
            bool ok = syncCv.wait_until(lk, deadline, [&]() { res = tryAcquire(); return res >= 0; });
            return ok ? (uint32_t)res : 0x00000102u;
        }
    }

    uint32_t waitSingle(uint32_t handleId, uint32_t timeoutMs, uint32_t callerTid) {
        return waitMultiple({handleId}, false, timeoutMs, callerTid);
    }

    uint32_t spawnGuestThread(uint32_t startAddr, uint32_t param, uint32_t* outTid) {
        int slot = allocThreadSlot();
        if (slot < 0) {
            ELOGE("CreateThread: no free thread slots");
            return 0;
        }
        auto wh = std::make_shared<WinHandle>();
        wh->kind = HandleKind::Thread;
        {
            std::lock_guard<std::mutex> lk(threadMtx);
            wh->tid = nextTid++;
        }
        if (outTid) *outTid = wh->tid;
        uint32_t hId = addHandle(wh);
        {
            std::lock_guard<std::mutex> lk(threadMtx);
            for (auto it = spawnedThreads.begin(); it != spawnedThreads.end(); ) {
                bool done = false;
                {
                    std::lock_guard<std::mutex> slk(syncMtx);
                    done = (*it)->exited;
                }
                if (done) {
                    if ((*it)->hostThread.joinable()) (*it)->hostThread.join();
                    it = spawnedThreads.erase(it);
                } else {
                    ++it;
                }
            }
            spawnedThreads.push_back(wh);
        }

        wh->hostThread = std::thread([this, wh, slot, startAddr, param]() {
#ifndef _WIN32
            setpriority(PRIO_PROCESS, 0, -16);
#endif
            AotThreadCtx tc;
            tc.engine = this;
            tc.slot = slot;
            tc.tid = wh->tid;
            tc.tebAddr = TEB_BASE_ADDR + slot * 0x1000;
            tc.stackBottom = STACK_BASE + slot * STACK_SIZE;
            tc.stackTop = tc.stackBottom + STACK_SIZE;
            initThreadCpu(&tc);

            uint32_t ret = callGuest(&tc, startAddr, {param}, false);
            freeThreadSlot(slot);
            std::lock_guard<std::mutex> lk(syncMtx);
            wh->exitCode = ret;
            wh->exited = true;
            syncCv.notify_all();
        });
        return hId;
    }

    static void thunkTrampoline(void* eng, AotThreadCtx* tc, uint32_t addr) {
        reinterpret_cast<Impl*>(eng)->handleWin32Thunk(tc, addr);
    }

    void handleWin32Thunk(AotThreadCtx* tc, uint32_t addr);
};

// =========================================================================
// C Linkage Dispatch / Trampoline / Trap called from lifted x86-32 C code
// =========================================================================
extern "C" {

void aot_dispatch(AotCpu* cpu, uint32_t addr) {
    if (addr >= THUNK_BASE && addr < THUNK_END) {
        auto* tc = reinterpret_cast<AotThreadCtx*>(cpu->host_ctx);
        tc->thunkFn(tc->engine, tc, addr);
        return;
    }
    AotFn fn = lookupAotFn(addr);
    if (__builtin_expect(fn != nullptr, 1)) {
        fn(cpu);
        return;
    }
    ELOGE("AOT: unmapped jump/call target 0x%08x (ESP=0x%08x, [ESP]=0x%08x)",
          addr, cpu->esp, r32(cpu->mem, cpu->esp));
    cpu->stop = 1;
}

void aot_trampoline(AotCpu* cpu, uint32_t expected_ret, uint32_t sp_limit) {
    while (!cpu->stop && cpu->eip != expected_ret) {
        if (cpu->eip == AOT_SENTINEL || cpu->esp >= sp_limit) return;
        aot_dispatch(cpu, cpu->eip);
    }
}

void aot_trap(AotCpu* cpu, uint32_t addr, const char* msg) {
    ELOGE("AOT TRAP at 0x%08x: %s (EAX=0x%08x ESP=0x%08x)",
          addr, msg ? msg : "", cpu->eax, cpu->esp);
    cpu->stop = 1;
}

} // extern "C"

// =========================================================================
// Win32 API Thunk Dispatcher
// =========================================================================
void Eloq33Engine::Impl::handleWin32Thunk(AotThreadCtx* tc, uint32_t addr) {
    AotCpu* cpu = &tc->cpu;
    uint32_t esp = cpu->esp;
    uint32_t retAddr = read32(esp);
    auto arg = [&](int idx) -> uint32_t {
        return read32(esp + 4 + idx * 4);
    };

    // Special thunk #1: ECI Callback (__cdecl)
    if (addr == THUNK_ECI_CALLBACK) {
        uint32_t msg = arg(1);
        uint32_t lparam = arg(2);
        uint32_t cbRet = 1;
        if (msg == 0 && lparam > 0 && !stopFlag.load() && activeCallback) {
            const int16_t* samples = reinterpret_cast<const int16_t*>(ptr(PCM_BUF_ADDR));
            if (!activeCallback(samples, (size_t)lparam)) {
                stopFlag.store(true);
            }
        }
        cpu->eax = cbRet;
        cpu->esp = esp + 4;
        cpu->eip = retAddr;
        return;
    }

    ThunkEntry te;
    {
        std::lock_guard<std::mutex> lk(thunkMtx);
        auto it = thunkByAddr.find(addr);
        if (it == thunkByAddr.end()) {
            ELOGE("Unknown thunk addr 0x%08x", addr);
            cpu->stop = 1;
            return;
        }
        te = it->second;
    }

    uint32_t retVal = 0;
    uint32_t nArgs = 0;
    const std::string& dll = te.dll;
    const std::string& fn = te.func;

    if (dll == "kernel32.dll") {
        if (fn == "GetVersion") {
            nArgs = 0; retVal = 0x05650004;
        } else if (fn == "GetVersionExA") {
            nArgs = 1;
            uint32_t p = arg(0);
            if (p && validGuest(p, 20)) {
                write32(p + 4, 4); write32(p + 8, 0);
                write32(p + 12, 1381); write32(p + 16, 2);
            }
            retVal = 1;
        } else if (fn == "GetCurrentProcess") {
            nArgs = 0; retVal = 0xFFFFFFFFu;
        } else if (fn == "GetCurrentProcessId") {
            nArgs = 0; retVal = 1000;
        } else if (fn == "GetCurrentThreadId") {
            nArgs = 0; retVal = tc->tid;
        } else if (fn == "GetLastError") {
            nArgs = 0; retVal = tc->lastError;
        } else if (fn == "SetLastError") {
            nArgs = 1; tc->lastError = arg(0); retVal = 0;
        } else if (fn == "GetTickCount") {
            nArgs = 0;
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now().time_since_epoch()).count();
            retVal = (uint32_t)ms;
        } else if (fn == "Sleep") {
            nArgs = 1;
            uint32_t ms = arg(0);
            if (ms > 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(std::min<uint32_t>(ms, 50)));
            } else {
                std::unique_lock<std::mutex> lk(winMtx);
                auto& q = msgQueues[tc->tid];
                if (q.empty()) {
                    winCv.wait_for(lk, std::chrono::microseconds(250), [&]() { return !q.empty(); });
                }
            }
            retVal = 0;
        } else if (fn == "SleepEx") {
            nArgs = 2;
            uint32_t ms = arg(0);
            if (ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(std::min<uint32_t>(ms, 50)));
            else std::this_thread::yield();
            retVal = 0;
        } else if (fn == "VirtualAlloc") {
            nArgs = 4; retVal = virtualAlloc(arg(0), arg(1), arg(2), arg(3));
        } else if (fn == "VirtualFree") {
            nArgs = 3; retVal = virtualFree(arg(0), arg(1), arg(2)) ? 1 : 0;
        } else if (fn == "VirtualQuery") {
            nArgs = 3;
            uint32_t qAddr = arg(0), buf = arg(1), len = arg(2);
            if (buf && len >= 28 && validGuest(buf, 28)) {
                uint32_t page = qAddr & ~0xFFFu;
                write32(buf + 0, page); write32(buf + 4, page);
                write32(buf + 8, 0x04); write32(buf + 12, 0x10000);
                write32(buf + 16, 0x1000); write32(buf + 20, 0x04);
                write32(buf + 24, 0x20000);
                retVal = 28;
            }
        } else if (fn == "GlobalMemoryStatus") {
            nArgs = 1;
            uint32_t p = arg(0);
            if (p && validGuest(p, 32)) {
                write32(p + 0, 32); write32(p + 4, 25);
                write32(p + 8, 64 * 1024 * 1024); write32(p + 12, 32 * 1024 * 1024);
                write32(p + 16, 64 * 1024 * 1024); write32(p + 20, 32 * 1024 * 1024);
                write32(p + 24, 64 * 1024 * 1024); write32(p + 28, 32 * 1024 * 1024);
            }
            retVal = 0;
        } else if (fn == "IsBadReadPtr") {
            nArgs = 2;
            retVal = validGuest(arg(0), std::max<uint32_t>(1, arg(1))) ? 0 : 1;
        } else if (fn == "InitializeCriticalSection") {
            nArgs = 1; getCriticalSection(arg(0)); retVal = 0;
        } else if (fn == "DeleteCriticalSection") {
            nArgs = 1; retVal = 0;
        } else if (fn == "EnterCriticalSection") {
            nArgs = 1; getCriticalSection(arg(0)).lock(); retVal = 0;
        } else if (fn == "LeaveCriticalSection") {
            nArgs = 1; getCriticalSection(arg(0)).unlock(); retVal = 0;
        } else if (fn == "TlsAlloc") {
            nArgs = 0;
            std::lock_guard<std::mutex> lk(tlsMtx);
            retVal = 0xFFFFFFFFu;
            for (uint32_t i = 0; i < 64; ++i) {
                if (!(tlsUsedMask & (1ULL << i))) {
                    tlsUsedMask |= (1ULL << i);
                    retVal = i;
                    break;
                }
            }
        } else if (fn == "TlsFree") {
            nArgs = 1;
            uint32_t idx = arg(0);
            if (idx < 64) {
                std::lock_guard<std::mutex> lk(tlsMtx);
                tlsUsedMask &= ~(1ULL << idx);
                retVal = 1;
            }
        } else if (fn == "TlsGetValue") {
            nArgs = 1;
            uint32_t idx = arg(0);
            retVal = (idx < 64) ? tc->tlsSlots[idx] : 0;
        } else if (fn == "TlsSetValue") {
            nArgs = 2;
            uint32_t idx = arg(0);
            if (idx < 64) { tc->tlsSlots[idx] = arg(1); retVal = 1; }
        } else if (fn == "CreateEventA") {
            nArgs = 4;
            auto h = std::make_shared<WinHandle>();
            h->kind = HandleKind::Event;
            h->manualReset = (arg(1) != 0);
            h->signaled = (arg(2) != 0);
            retVal = addHandle(h);
        } else if (fn == "SetEvent") {
            nArgs = 1;
            if (auto h = getHandle(arg(0))) {
                std::lock_guard<std::mutex> lk(syncMtx);
                h->signaled = true;
                syncCv.notify_all();
                retVal = 1;
            }
        } else if (fn == "ResetEvent") {
            nArgs = 1;
            if (auto h = getHandle(arg(0))) {
                std::lock_guard<std::mutex> lk(syncMtx);
                h->signaled = false;
                retVal = 1;
            }
        } else if (fn == "PulseEvent") {
            nArgs = 1;
            if (auto h = getHandle(arg(0))) {
                std::lock_guard<std::mutex> lk(syncMtx);
                h->signaled = true;
                syncCv.notify_all();
                h->signaled = false;
                retVal = 1;
            }
        } else if (fn == "CreateMutexA") {
            nArgs = 3;
            auto h = std::make_shared<WinHandle>();
            h->kind = HandleKind::Mutex;
            if (arg(1)) { h->ownerTid = tc->tid; h->lockCount = 1; }
            retVal = addHandle(h);
        } else if (fn == "ReleaseMutex") {
            nArgs = 1;
            if (auto h = getHandle(arg(0))) {
                std::lock_guard<std::mutex> lk(syncMtx);
                if (h->ownerTid == tc->tid) {
                    if (--h->lockCount <= 0) {
                        h->ownerTid = 0; h->lockCount = 0;
                        syncCv.notify_all();
                    }
                    retVal = 1;
                }
            }
        } else if (fn == "WaitForSingleObject") {
            nArgs = 2; retVal = waitSingle(arg(0), arg(1), tc->tid);
        } else if (fn == "WaitForMultipleObjects") {
            nArgs = 4;
            uint32_t count = arg(0), pHandles = arg(1);
            bool bWaitAll = (arg(2) != 0);
            uint32_t timeoutMs = arg(3);
            if (count == 0 || !pHandles || count > 64) {
                retVal = 0xFFFFFFFFu;
            } else {
                std::vector<uint32_t> hids;
                hids.reserve(count);
                for (uint32_t i = 0; i < count; ++i) hids.push_back(read32(pHandles + i * 4));
                retVal = waitMultiple(hids, bWaitAll, timeoutMs, tc->tid);
            }
        } else if (fn == "CreateThread") {
            nArgs = 6;
            uint32_t startAddr = arg(2), param = arg(3), pTid = arg(5), tid = 0;
            retVal = spawnGuestThread(startAddr, param, &tid);
            if (pTid) write32(pTid, tid);
        } else if (fn == "ExitThread") {
            nArgs = 1;
            cpu->eax = arg(0);
            cpu->stop = 1;
            return;
        } else if (fn == "GetExitCodeThread") {
            nArgs = 2;
            uint32_t pCode = arg(1);
            if (auto h = getHandle(arg(0))) {
                std::lock_guard<std::mutex> lk(syncMtx);
                if (pCode) write32(pCode, h->exited ? h->exitCode : 259);
                retVal = 1;
            }
        } else if (fn == "SetThreadPriority") {
            nArgs = 2; retVal = 1;
        } else if (fn == "GetThreadPriority") {
            nArgs = 1; retVal = 0;
        } else if (fn == "CloseHandle") {
            nArgs = 1;
            uint32_t hid = arg(0);
            std::shared_ptr<WinHandle> h;
            {
                std::lock_guard<std::mutex> lk(handleMtx);
                auto it = handles.find(hid);
                if (it != handles.end()) { h = it->second; handles.erase(it); }
            }
            if (h && h->kind == HandleKind::File && h->fd >= 0) {
                host_close(h->fd); h->fd = -1;
            }
            retVal = 1;
        } else if (fn == "LoadLibraryA") {
            nArgs = 1;
            std::string name = readCString(arg(0));
            LoadedModule* m = loadPeDll(tc, name);
            retVal = m ? m->base : 0;
            if (!m) tc->lastError = 126;
        } else if (fn == "FreeLibrary") {
            nArgs = 1; retVal = 1;
        } else if (fn == "GetModuleHandleA") {
            nArgs = 1;
            uint32_t pName = arg(0);
            if (!pName) {
                retVal = modules.empty() ? 0x00400000u : modules[0]->base;
            } else {
                std::string name = toLower(baseName(readCString(pName)));
                if (name == "kernel32.dll" || name == "kernel32") retVal = 0x70000001u;
                else if (name == "advapi32.dll" || name == "advapi32") retVal = 0x70000002u;
                else if (name == "user32.dll" || name == "user32") retVal = 0x70000003u;
                else if (name == "winmm.dll" || name == "winmm") retVal = 0x70000004u;
                else if (name == "ole32.dll" || name == "ole32") retVal = 0x70000005u;
                else if (name == "comdlg32.dll" || name == "comdlg32") retVal = 0x70000006u;
                else {
                    auto* m = findLoadedModuleByName(name);
                    retVal = m ? m->base : 0;
                }
            }
        } else if (fn == "GetModuleFileNameA") {
            nArgs = 3;
            uint32_t hMod = arg(0), buf = arg(1), sz = arg(2);
            auto* m = hMod ? findLoadedModuleByBase(hMod) : (modules.empty() ? nullptr : modules[0].get());
            std::string path = m ? m->fullPath : (baseDir + "/eci32d.dll");
            writeCString(buf, path, sz);
            retVal = (uint32_t)std::min<size_t>(path.size(), sz ? sz - 1 : 0);
        } else if (fn == "GetProcAddress") {
            nArgs = 2;
            uint32_t hMod = arg(0), pName = arg(1);
            if (hMod >= 0x70000001u && hMod <= 0x70000006u) {
                static const char* kSysDlls[] = {
                    "kernel32.dll", "advapi32.dll", "user32.dll",
                    "winmm.dll", "ole32.dll", "comdlg32.dll"
                };
                if ((pName & 0xFFFF0000u) != 0) {
                    retVal = getOrCreateThunk(kSysDlls[hMod - 0x70000001u], readCString(pName));
                }
            } else if (auto* m = findLoadedModuleByBase(hMod)) {
                if ((pName & 0xFFFF0000u) == 0) {
                    auto it = m->exportsByOrd.find((uint16_t)pName);
                    if (it != m->exportsByOrd.end()) retVal = it->second;
                } else {
                    auto it = m->exportsByName.find(readCString(pName));
                    if (it != m->exportsByName.end()) retVal = it->second;
                }
            }
        } else if (fn == "SearchPathA") {
            nArgs = 6;
            std::string fnStr = readCString(arg(1));
            uint32_t nBuf = arg(3), lpBuf = arg(4), lpFilePart = arg(5);
            std::string found = findFileCaseInsensitive(fnStr);
            if (!found.empty()) {
                writeCString(lpBuf, found, nBuf);
                if (lpFilePart) {
                    size_t sl = found.find_last_of('/');
                    write32(lpFilePart, lpBuf + (uint32_t)(sl == std::string::npos ? 0 : sl + 1));
                }
                retVal = (uint32_t)found.size();
            } else retVal = 0;
        } else if (fn == "CreateFileA") {
            nArgs = 7;
            std::string reqPath = readCString(arg(0));
            uint32_t access = arg(1), creation = arg(4);
            std::string hostPath = findFileCaseInsensitive(reqPath);
            if (hostPath.empty()) {
                hostPath = reqPath;
                for (char& c : hostPath) if (c == '\\') c = '/';
                if (!hostPath.empty() && hostPath[0] != '/') hostPath = currentDir + "/" + hostPath;
            }
            int flags = O_BINARY;
            bool wantWrite = (access & 0x40000000u) != 0;
            bool wantRead = (access & 0x80000000u) != 0;
            if (wantRead && wantWrite) flags |= O_RDWR;
            else if (wantWrite) flags |= O_WRONLY;
            else flags |= O_RDONLY;
            if (creation == 1) flags |= O_CREAT | O_EXCL;
            else if (creation == 2) flags |= O_CREAT | O_TRUNC;
            else if (creation == 4) flags |= O_CREAT;
            else if (creation == 5) flags |= O_TRUNC;

            int fd = host_open(hostPath.c_str(), flags, 0644);
            if (fd < 0) {
                tc->lastError = 2;
                retVal = 0xFFFFFFFFu;
            } else {
                auto h = std::make_shared<WinHandle>();
                h->kind = HandleKind::File;
                h->fd = fd;
                h->path = hostPath;
                retVal = addHandle(h);
            }
        } else if (fn == "ReadFile") {
            nArgs = 5;
            uint32_t hid = arg(0), buf = arg(1), toRead = arg(2), pRead = arg(3);
            auto h = getHandle(hid);
            if (h && h->kind == HandleKind::File && h->fd >= 0 && validGuest(buf, toRead)) {
                int r = host_read(h->fd, ptr(buf), toRead);
                if (r < 0) retVal = 0;
                else { if (pRead) write32(pRead, (uint32_t)r); retVal = 1; }
            } else { if (pRead) write32(pRead, 0); retVal = 0; }
        } else if (fn == "WriteFile") {
            nArgs = 5;
            uint32_t hid = arg(0), buf = arg(1), toWrite = arg(2), pWritten = arg(3);
            if (hid == 0xFFFFFFF5u || hid == 0xFFFFFFF4u || hid == 1 || hid == 2) {
                if (pWritten) write32(pWritten, toWrite);
                retVal = 1;
            } else if (auto h = getHandle(hid); h && h->kind == HandleKind::File && h->fd >= 0 && validGuest(buf, toWrite)) {
                int w = host_write(h->fd, ptr(buf), toWrite);
                if (w < 0) retVal = 0;
                else { if (pWritten) write32(pWritten, (uint32_t)w); retVal = 1; }
            } else { if (pWritten) write32(pWritten, 0); retVal = 0; }
        } else if (fn == "SetFilePointer") {
            nArgs = 4;
            auto h = getHandle(arg(0));
            int32_t dist = (int32_t)arg(1);
            uint32_t method = arg(3);
            if (h && h->kind == HandleKind::File && h->fd >= 0) {
                int whence = (method == 1) ? SEEK_CUR : (method == 2 ? SEEK_END : SEEK_SET);
                long pos = host_lseek(h->fd, dist, whence);
                retVal = (pos < 0) ? 0xFFFFFFFFu : (uint32_t)pos;
            } else retVal = 0xFFFFFFFFu;
        } else if (fn == "GetFileSize") {
            nArgs = 2;
            auto h = getHandle(arg(0));
            uint32_t pHigh = arg(1);
            if (h && h->kind == HandleKind::File && h->fd >= 0) {
                struct stat st;
                if (fstat(h->fd, &st) == 0) {
                    if (pHigh) write32(pHigh, (uint32_t)((uint64_t)st.st_size >> 32));
                    retVal = (uint32_t)(st.st_size & 0xFFFFFFFFu);
                } else retVal = 0xFFFFFFFFu;
            } else retVal = 0xFFFFFFFFu;
        } else if (fn == "GetFileType") {
            nArgs = 1;
            uint32_t hid = arg(0);
            retVal = (hid == 0xFFFFFFF6u || hid == 0xFFFFFFF5u || hid == 0xFFFFFFF4u) ? 2 : 1;
        } else if (fn == "GetFileAttributesA") {
            nArgs = 1;
            if (!findFileCaseInsensitive(readCString(arg(0))).empty()) retVal = 0x80;
            else { tc->lastError = 2; retVal = 0xFFFFFFFFu; }
        } else if (fn == "GetStdHandle") {
            nArgs = 1; retVal = arg(0);
        } else if (fn == "SetStdHandle" || fn == "SetHandleCount" || fn == "SetConsoleCtrlHandler" ||
                   fn == "SetConsoleMode" || fn == "SetFileAttributesA" || fn == "SetEndOfFile" ||
                   fn == "FlushFileBuffers" || fn == "LockFile" || fn == "UnlockFile" ||
                   fn == "SetFileTime" || fn == "DeleteFileA" || fn == "CreateDirectoryA" ||
                   fn == "RemoveDirectoryA" || fn == "MoveFileA" || fn == "Beep" ||
                   fn == "OutputDebugStringA" || fn == "UnhandledExceptionFilter") {
            if (fn == "SetHandleCount" || fn == "SetEndOfFile" || fn == "FlushFileBuffers" ||
                fn == "DeleteFileA" || fn == "RemoveDirectoryA" || fn == "OutputDebugStringA" ||
                fn == "UnhandledExceptionFilter") nArgs = 1;
            else if (fn == "SetStdHandle" || fn == "SetConsoleCtrlHandler" || fn == "SetConsoleMode" ||
                     fn == "SetFileAttributesA" || fn == "CreateDirectoryA" || fn == "MoveFileA" ||
                     fn == "Beep") nArgs = 2;
            else if (fn == "SetFileTime") nArgs = 4;
            else nArgs = 5;
            retVal = 1;
        } else if (fn == "GetCommandLineA") {
            nArgs = 0; retVal = CMDLINE_ADDR;
        } else if (fn == "GetEnvironmentStrings") {
            nArgs = 0; retVal = ENV_ADDR;
        } else if (fn == "GetEnvironmentVariableA") {
            nArgs = 3; retVal = 0;
        } else if (fn == "SetEnvironmentVariableA") {
            nArgs = 2; retVal = 1;
        } else if (fn == "GetStartupInfoA") {
            nArgs = 1;
            uint32_t p = arg(0);
            if (p && validGuest(p, 68)) { memset(ptr(p), 0, 68); write32(p, 68); }
            retVal = 0;
        } else if (fn == "GetCurrentDirectoryA") {
            nArgs = 2;
            writeCString(arg(1), currentDir, arg(0));
            retVal = (uint32_t)currentDir.size();
        } else if (fn == "SetCurrentDirectoryA") {
            nArgs = 1; retVal = 1;
        } else if (fn == "GetFullPathNameA") {
            nArgs = 4;
            std::string fnStr = readCString(arg(0));
            uint32_t sz = arg(1), buf = arg(2), pPart = arg(3);
            std::string full = findFileCaseInsensitive(fnStr);
            if (full.empty()) full = fnStr;
            writeCString(buf, full, sz);
            if (pPart) {
                size_t sl = full.find_last_of("/\\");
                write32(pPart, buf + (uint32_t)(sl == std::string::npos ? 0 : sl + 1));
            }
            retVal = (uint32_t)full.size();
        } else if (fn == "GetDriveTypeA") {
            nArgs = 1; retVal = 3;
        } else if (fn == "GetLogicalDrives") {
            nArgs = 0; retVal = 0x04;
        } else if (fn == "GetLocalTime") {
            nArgs = 1;
            uint32_t p = arg(0);
            if (p && validGuest(p, 16)) {
                time_t now = time(nullptr);
                struct tm tmv = {};
#ifdef _WIN32
                localtime_s(&tmv, &now);
#else
                localtime_r(&now, &tmv);
#endif
                write16(p + 0, (uint16_t)(tmv.tm_year + 1900));
                write16(p + 2, (uint16_t)(tmv.tm_mon + 1));
                write16(p + 4, (uint16_t)tmv.tm_wday);
                write16(p + 6, (uint16_t)tmv.tm_mday);
                write16(p + 8, (uint16_t)tmv.tm_hour);
                write16(p + 10, (uint16_t)tmv.tm_min);
                write16(p + 12, (uint16_t)tmv.tm_sec);
                write16(p + 14, 0);
            }
            retVal = 0;
        } else if (fn == "GetTimeZoneInformation") {
            nArgs = 1;
            uint32_t p = arg(0);
            if (p && validGuest(p, 172)) memset(ptr(p), 0, 172);
            retVal = 0;
        } else if (fn == "FileTimeToLocalFileTime" || fn == "LocalFileTimeToFileTime") {
            nArgs = 2;
            uint32_t src = arg(0), dst = arg(1);
            if (src && dst && validGuest(src, 8) && validGuest(dst, 8)) memcpy(ptr(dst), ptr(src), 8);
            retVal = 1;
        } else if (fn == "FileTimeToSystemTime" || fn == "SystemTimeToFileTime") {
            nArgs = 2; retVal = 1;
        } else if (fn == "GetFileTime") {
            nArgs = 4; retVal = 1;
        } else if (fn == "GetPrivateProfileStringA") {
            nArgs = 6;
            std::string defVal = readCString(arg(2));
            uint32_t buf = arg(3), sz = arg(4);
            writeCString(buf, defVal, sz);
            retVal = (uint32_t)std::min<size_t>(defVal.size(), sz ? sz - 1 : 0);
        } else if (fn == "WritePrivateProfileStringA") {
            nArgs = 4; retVal = 1;
        } else if (fn == "FindFirstFileA") {
            nArgs = 2; retVal = 0xFFFFFFFFu;
        } else if (fn == "FindNextFileA") {
            nArgs = 2; retVal = 0;
        } else if (fn == "FindClose") {
            nArgs = 1; retVal = 1;
        } else if (fn == "DuplicateHandle") {
            nArgs = 7;
            if (arg(3)) write32(arg(3), arg(1));
            retVal = 1;
        } else if (fn == "GetConsoleMode") {
            nArgs = 2; if (arg(1)) write32(arg(1), 0); retVal = 0;
        } else if (fn == "GetConsoleScreenBufferInfo") {
            nArgs = 2; retVal = 0;
        } else if (fn == "GetLargestConsoleWindowSize") {
            nArgs = 1; retVal = (25u << 16) | 80u;
        } else if (fn == "SetLocalTime") {
            nArgs = 1; retVal = 1;
        } else if (fn == "SetConsoleCursorInfo" || fn == "SetConsoleCursorPosition" ||
                   fn == "SetConsoleScreenBufferSize" || fn == "GetNumberOfConsoleInputEvents" ||
                   fn == "GetExitCodeProcess") {
            nArgs = 2; retVal = 0;
        } else if (fn == "SetConsoleWindowInfo" || fn == "DosDateTimeToFileTime" ||
                   fn == "FileTimeToDosDateTime") {
            nArgs = 3; retVal = 0;
        } else if (fn == "PeekConsoleInputA" || fn == "ReadConsoleInputA" ||
                   fn == "CreatePipe" || fn == "RaiseException" || fn == "RtlUnwind") {
            nArgs = 4; retVal = 0;
        } else if (fn == "ScrollConsoleScreenBufferA" || fn == "FillConsoleOutputAttribute" ||
                   fn == "FillConsoleOutputCharacterA" || fn == "ReadConsoleOutputA" ||
                   fn == "WriteConsoleOutputA" || fn == "GetDiskFreeSpaceA") {
            nArgs = 5; retVal = 0;
        } else if (fn == "GetVolumeInformationA") {
            nArgs = 8; retVal = 0;
        } else if (fn == "CreateProcessA") {
            nArgs = 10; retVal = 0;
        } else if (fn == "ExitProcess") {
            nArgs = 1; ELOGW("Guest ExitProcess(%u)", arg(0)); cpu->stop = 1; return;
        } else {
            ELOGW("Unhandled KERNEL32!%s", fn.c_str()); retVal = 0;
        }
    } else if (dll == "advapi32.dll") {
        auto resolveRoot = [&](uint32_t hKey) -> RegNode* {
            if (hKey == 0x80000002u) return &regHklm;
            if (hKey == 0x80000001u) return &regHkcu;
            auto it = regHandles.find(hKey);
            return (it == regHandles.end()) ? nullptr : it->second;
        };
        std::lock_guard<std::mutex> lk(regMtx);
        if (fn == "RegOpenKeyExA") {
            nArgs = 5;
            RegNode* root = resolveRoot(arg(0));
            RegNode* target = root ? getOrCreateRegPath(root, readCString(arg(1)), false) : nullptr;
            if (target && arg(4)) {
                uint32_t h = nextRegHandle++;
                regHandles[h] = target;
                write32(arg(4), h);
                retVal = 0;
            } else retVal = 2;
        } else if (fn == "RegCreateKeyExA") {
            nArgs = 9;
            RegNode* root = resolveRoot(arg(0));
            RegNode* target = root ? getOrCreateRegPath(root, readCString(arg(1)), true) : nullptr;
            if (target && arg(7)) {
                uint32_t h = nextRegHandle++;
                regHandles[h] = target;
                write32(arg(7), h);
                if (arg(8)) write32(arg(8), 2);
                retVal = 0;
            } else retVal = 5;
        } else if (fn == "RegCloseKey") {
            nArgs = 1; regHandles.erase(arg(0)); retVal = 0;
        } else if (fn == "RegQueryInfoKeyA") {
            nArgs = 12;
            RegNode* node = resolveRoot(arg(0));
            if (!node) retVal = 6;
            else {
                if (arg(4)) write32(arg(4), (uint32_t)node->subkeys.size());
                uint32_t maxSub = 0, maxValName = 0, maxValLen = 0;
                for (auto& kv : node->origNames) maxSub = std::max<uint32_t>(maxSub, (uint32_t)kv.second.size());
                for (auto& kv : node->origValNames) maxValName = std::max<uint32_t>(maxValName, (uint32_t)kv.second.size());
                for (auto& kv : node->values) maxValLen = std::max<uint32_t>(maxValLen, (uint32_t)kv.second.data.size());
                if (arg(5)) write32(arg(5), maxSub);
                if (arg(6)) write32(arg(6), 0);
                if (arg(7)) write32(arg(7), (uint32_t)node->values.size());
                if (arg(8)) write32(arg(8), maxValName);
                if (arg(9)) write32(arg(9), maxValLen);
                retVal = 0;
            }
        } else if (fn == "RegEnumKeyExA") {
            nArgs = 8;
            RegNode* node = resolveRoot(arg(0));
            uint32_t idx = arg(1), lpName = arg(2), lpcName = arg(3);
            if (!node || idx >= node->subkeys.size()) retVal = 259;
            else {
                auto it = node->subkeys.begin(); std::advance(it, idx);
                const std::string& orig = node->origNames[it->first];
                uint32_t cap = lpcName ? read32(lpcName) : 0;
                writeCString(lpName, orig, cap);
                if (lpcName) write32(lpcName, (uint32_t)orig.size());
                retVal = 0;
            }
        } else if (fn == "RegEnumValueA") {
            nArgs = 8;
            RegNode* node = resolveRoot(arg(0));
            uint32_t idx = arg(1), lpName = arg(2), lpcName = arg(3), lpType = arg(5), lpData = arg(6), lpcbData = arg(7);
            if (!node || idx >= node->values.size()) retVal = 259;
            else {
                auto it = node->values.begin(); std::advance(it, idx);
                const std::string& orig = node->origValNames[it->first];
                writeCString(lpName, orig, lpcName ? read32(lpcName) : 0);
                if (lpcName) write32(lpcName, (uint32_t)orig.size());
                if (lpType) write32(lpType, it->second.type);
                if (lpcbData) {
                    uint32_t cap = read32(lpcbData);
                    if (lpData && cap >= it->second.data.size() && validGuest(lpData, (uint32_t)it->second.data.size())) {
                        memcpy(ptr(lpData), it->second.data.data(), it->second.data.size());
                    }
                    write32(lpcbData, (uint32_t)it->second.data.size());
                }
                retVal = 0;
            }
        } else if (fn == "RegQueryValueExA") {
            nArgs = 6;
            RegNode* node = resolveRoot(arg(0));
            std::string valName = toLower(readCString(arg(1)));
            uint32_t lpType = arg(3), lpData = arg(4), lpcbData = arg(5);
            if (!node) retVal = 6;
            else {
                auto it = node->values.find(valName);
                if (it == node->values.end()) retVal = 2;
                else {
                    if (lpType) write32(lpType, it->second.type);
                    uint32_t needed = (uint32_t)it->second.data.size();
                    if (lpcbData) {
                        uint32_t cap = read32(lpcbData);
                        write32(lpcbData, needed);
                        if (lpData) {
                            if (cap < needed) retVal = 234;
                            else {
                                if (validGuest(lpData, needed)) memcpy(ptr(lpData), it->second.data.data(), needed);
                                retVal = 0;
                            }
                        } else retVal = 0;
                    } else retVal = 0;
                }
            }
        } else if (fn == "RegSetValueExA") {
            nArgs = 6;
            RegNode* node = resolveRoot(arg(0));
            std::string valName = readCString(arg(1));
            uint32_t type = arg(3), lpData = arg(4), cbData = arg(5);
            if (node && lpData && validGuest(lpData, cbData)) {
                std::string ln = toLower(valName);
                RegValue rv; rv.type = type;
                rv.data.assign(ptr(lpData), ptr(lpData) + cbData);
                node->values[ln] = std::move(rv);
                node->origValNames[ln] = valName;
                retVal = 0;
            } else retVal = 5;
        } else if (fn == "RegDeleteKeyA" || fn == "RegDeleteValueA") {
            nArgs = 2; retVal = 0;
        } else {
            ELOGW("Unhandled ADVAPI32!%s", fn.c_str()); retVal = 0;
        }
    } else if (dll == "user32.dll") {
        if (fn == "MessageBoxA") {
            nArgs = 4;
            ELOGW("Guest MessageBoxA: %s | %s", readCString(arg(2)).c_str(), readCString(arg(1)).c_str());
            retVal = 1;
        } else if (fn == "RegisterClassExA") {
            nArgs = 1;
            uint32_t pWc = arg(0);
            if (pWc && validGuest(pWc, 48)) {
                uint32_t wndProc = read32(pWc + 8);
                std::string clsName = toLower(readCString(read32(pWc + 40)));
                std::lock_guard<std::mutex> lk(winMtx);
                wndClasses[clsName] = wndProc;
            }
            retVal = 1;
        } else if (fn == "UnregisterClassA") {
            nArgs = 2; retVal = 1;
        } else if (fn == "CreateWindowExA") {
            nArgs = 12;
            uint32_t pClsName = arg(1);
            std::string clsName = (pClsName > 0xFFFFu) ? toLower(readCString(pClsName)) : "";
            uint32_t wndProc = 0, hwnd = 0;
            {
                std::lock_guard<std::mutex> lk(winMtx);
                auto it = wndClasses.find(clsName);
                if (it != wndClasses.end()) wndProc = it->second;
                hwnd = nextHwnd++;
                windows[hwnd] = {hwnd, wndProc, tc->tid, {}};
            }
            retVal = hwnd;
        } else if (fn == "DestroyWindow") {
            nArgs = 1;
            std::lock_guard<std::mutex> lk(winMtx);
            windows.erase(arg(0));
            retVal = 1;
        } else if (fn == "SetWindowLongA") {
            nArgs = 3;
            uint32_t hwnd = arg(0), val = arg(2);
            int32_t idx = (int32_t)arg(1);
            std::lock_guard<std::mutex> lk(winMtx);
            auto it = windows.find(hwnd);
            if (it != windows.end()) {
                retVal = it->second.longs[idx];
                it->second.longs[idx] = val;
                if (idx == -4) it->second.wndProc = val;
            }
        } else if (fn == "GetWindowLongA") {
            nArgs = 2;
            uint32_t hwnd = arg(0);
            int32_t idx = (int32_t)arg(1);
            std::lock_guard<std::mutex> lk(winMtx);
            auto it = windows.find(hwnd);
            if (it != windows.end()) {
                if (idx == -4) retVal = it->second.wndProc;
                else {
                    auto lit = it->second.longs.find(idx);
                    retVal = (lit != it->second.longs.end()) ? lit->second : 0;
                }
            }
        } else if (fn == "PostMessageA") {
            nArgs = 4;
            uint32_t hwnd = arg(0), msg = arg(1), wp = arg(2), lp = arg(3);
            std::lock_guard<std::mutex> lk(winMtx);
            uint32_t targetTid = tc->tid;
            auto it = windows.find(hwnd);
            if (it != windows.end()) targetTid = it->second.ownerTid;
            msgQueues[targetTid].push_back({hwnd, msg, wp, lp});
            winCv.notify_all();
            retVal = 1;
        } else if (fn == "PostThreadMessageA") {
            nArgs = 4;
            std::lock_guard<std::mutex> lk(winMtx);
            msgQueues[arg(0)].push_back({0, arg(1), arg(2), arg(3)});
            winCv.notify_all();
            retVal = 1;
        } else if (fn == "PeekMessageA") {
            nArgs = 5;
            uint32_t lpMsg = arg(0), hwndFilter = arg(1), minF = arg(2), maxF = arg(3), removeFlag = arg(4);
            std::lock_guard<std::mutex> lk(winMtx);
            auto& q = msgQueues[tc->tid];
            retVal = 0;
            for (size_t i = 0; i < q.size(); ++i) {
                const WinMsg& m = q[i];
                if (hwndFilter != 0 && m.hwnd != hwndFilter) continue;
                if ((minF != 0 || maxF != 0) && (m.msg < minF || m.msg > maxF)) continue;
                if (lpMsg && validGuest(lpMsg, 28)) {
                    write32(lpMsg + 0, m.hwnd); write32(lpMsg + 4, m.msg);
                    write32(lpMsg + 8, m.wParam); write32(lpMsg + 12, m.lParam);
                    write32(lpMsg + 16, 0); write32(lpMsg + 20, 0); write32(lpMsg + 24, 0);
                }
                if (removeFlag & 1) q.erase(q.begin() + (ptrdiff_t)i);
                retVal = 1;
                break;
            }
        } else if (fn == "DispatchMessageA") {
            nArgs = 1;
            uint32_t lpMsg = arg(0);
            uint32_t hwnd = read32(lpMsg + 0), msg = read32(lpMsg + 4), wp = read32(lpMsg + 8), lp = read32(lpMsg + 12);
            uint32_t wndProc = 0;
            {
                std::lock_guard<std::mutex> lk(winMtx);
                auto it = windows.find(hwnd);
                if (it != windows.end()) wndProc = it->second.wndProc;
            }
            if (wndProc) {
                cpu->esp = esp + 8;
                push32(cpu, lp); push32(cpu, wp); push32(cpu, msg); push32(cpu, hwnd); push32(cpu, retAddr);
                cpu->eip = wndProc;
                aot_dispatch(cpu, wndProc);
                return;
            }
            retVal = 0;
        } else if (fn == "SendMessageA") {
            nArgs = 4;
            uint32_t hwnd = arg(0), msg = arg(1), wp = arg(2), lp = arg(3);
            uint32_t wndProc = 0, ownerTid = 0;
            {
                std::lock_guard<std::mutex> lk(winMtx);
                auto it = windows.find(hwnd);
                if (it != windows.end()) { wndProc = it->second.wndProc; ownerTid = it->second.ownerTid; }
            }
            if (wndProc && ownerTid == tc->tid) {
                cpu->esp = esp + 20;
                push32(cpu, lp); push32(cpu, wp); push32(cpu, msg); push32(cpu, hwnd); push32(cpu, retAddr);
                cpu->eip = wndProc;
                aot_dispatch(cpu, wndProc);
                return;
            } else if (ownerTid != 0) {
                std::lock_guard<std::mutex> lk(winMtx);
                msgQueues[ownerTid].push_back({hwnd, msg, wp, lp});
                winCv.notify_all();
            }
            retVal = 0;
        } else if (fn == "DefWindowProcA" || fn == "SetTimer") {
            nArgs = 4; retVal = (fn == "SetTimer") ? 1 : 0;
        } else if (fn == "KillTimer" || fn == "EnableWindow" || fn == "SetWindowTextA" ||
                   fn == "EndDialog" || fn == "IsDlgButtonChecked" || fn == "GetDlgItem" ||
                   fn == "EnumThreadWindows") {
            nArgs = 2; retVal = (fn == "KillTimer" || fn == "EndDialog") ? 1 : 0;
        } else if (fn == "TranslateMessage" || fn == "SetFocus") {
            nArgs = 1; retVal = 0;
        } else if (fn == "CheckDlgButton" || fn == "SetDlgItemTextA" ||
                   fn == "SetDlgItemInt" || fn == "CheckRadioButton") {
            nArgs = (fn == "SetDlgItemInt" || fn == "CheckRadioButton") ? 4 : 3;
            retVal = 1;
        } else if (fn == "LoadStringA" || fn == "GetDlgItemTextA") {
            nArgs = 4; retVal = 0;
        } else if (fn == "GetDesktopWindow") {
            nArgs = 0; retVal = 0x1000;
        } else if (fn == "DialogBoxParamA" || fn == "SetScrollRange") {
            nArgs = 5; retVal = 0;
        } else if (fn == "SetScrollPos") {
            nArgs = 4; retVal = 0;
        } else {
            ELOGW("Unhandled USER32!%s", fn.c_str()); retVal = 0;
        }
    } else if (dll == "winmm.dll") {
        if (fn == "timeGetTime") {
            nArgs = 0;
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now().time_since_epoch()).count();
            retVal = (uint32_t)ms;
        } else if (fn == "timeBeginPeriod" || fn == "timeEndPeriod" || fn == "timeKillEvent") {
            nArgs = 1; retVal = 0;
        } else if (fn == "timeGetDevCaps") {
            nArgs = 2;
            uint32_t p = arg(0);
            if (p && validGuest(p, 8)) { write32(p, 1); write32(p + 4, 1000); }
            retVal = 0;
        } else if (fn == "timeSetEvent") {
            nArgs = 5; retVal = 1;
        } else {
            ELOGW("Unhandled WINMM!%s", fn.c_str()); retVal = 0;
        }
    } else if (dll == "ole32.dll") {
        if (fn == "CoInitialize") { nArgs = 1; retVal = 0; }
        else if (fn == "CoUninitialize") { nArgs = 0; retVal = 0; }
        else if (fn == "CoCreateInstance") { nArgs = 5; retVal = 0x80004002u; }
        else { nArgs = 0; retVal = 0; }
    } else if (dll == "comdlg32.dll") {
        nArgs = 1; retVal = 0;
    } else {
        ELOGW("Unhandled thunk %s!%s", dll.c_str(), fn.c_str()); retVal = 0;
    }

    cpu->eax = retVal;
    cpu->esp = esp + 4 + nArgs * 4;
    cpu->eip = retAddr;
}

// =========================================================================
// Public Eloq33Engine wrapper
// =========================================================================

Eloq33Engine::Eloq33Engine() : impl_(new Impl()) {}

Eloq33Engine::~Eloq33Engine() {
    shutdown();
    delete impl_;
}

bool Eloq33Engine::initialize(const std::string& baseDir,
                              const std::vector<std::string>& extraSynDirs) {
    shutdown();
    ensureDispatchTableBuilt();

    impl_->baseDir = baseDir;
    impl_->currentDir = baseDir;
    impl_->searchDirs.clear();
    for (const auto& d : extraSynDirs) {
        if (!d.empty()) impl_->searchDirs.push_back(d);
    }
    impl_->searchDirs.push_back(baseDir);

#ifdef _WIN32
    impl_->ram = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, GUEST_TOTAL_SZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!impl_->ram) {
        impl_->lastError = "VirtualAlloc failed";
        return false;
    }
#else
    impl_->ram = static_cast<uint8_t*>(
        mmap(nullptr, GUEST_TOTAL_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (impl_->ram == MAP_FAILED) {
        impl_->ram = nullptr;
        impl_->lastError = "mmap failed";
        return false;
    }
#endif

    impl_->writeCString(CMDLINE_ADDR, "eloq33.exe", 256);
    memset(impl_->ptr(ENV_ADDR), 0, 16);

    impl_->populateRegistryAndVoices();
    if (impl_->availableVoices.empty()) {
        impl_->lastError = "No Eloquence 3.3 .syn voice files found in " + baseDir;
        shutdown();
        return false;
    }

    impl_->mainThread = std::make_unique<AotThreadCtx>();
    impl_->mainThread->engine = impl_;
    impl_->mainThread->slot = impl_->allocThreadSlot();
    impl_->mainThread->tid = impl_->nextTid++;
    impl_->mainThread->tebAddr = TEB_BASE_ADDR + impl_->mainThread->slot * 0x1000;
    impl_->mainThread->stackBottom = STACK_BASE + impl_->mainThread->slot * STACK_SIZE;
    impl_->mainThread->stackTop = impl_->mainThread->stackBottom + STACK_SIZE;
    impl_->initThreadCpu(impl_->mainThread.get());

    auto* cwMod = impl_->loadPeDll(impl_->mainThread.get(), "cw3220mt.dll");
    if (!cwMod) { impl_->lastError = "Failed to load cw3220mt.dll"; shutdown(); return false; }
    auto* eciMod = impl_->loadPeDll(impl_->mainThread.get(), "eci32d.dll");
    if (!eciMod) { impl_->lastError = "Failed to load eci32d.dll"; shutdown(); return false; }

    auto getExp = [&](const char* name) -> uint32_t {
        auto it = eciMod->exportsByName.find(name);
        return (it == eciMod->exportsByName.end()) ? 0 : it->second;
    };
    impl_->fnEciVersion          = getExp("eciVersion");
    impl_->fnEciNew              = getExp("eciNew");
    impl_->fnEciDelete           = getExp("eciDelete");
    impl_->fnEciReset            = getExp("eciReset");
    impl_->fnEciStop             = getExp("eciStop");
    impl_->fnEciAddText          = getExp("eciAddText");
    impl_->fnEciSynthesize       = getExp("eciSynthesize");
    impl_->fnEciSynchronize      = getExp("eciSynchronize");
    impl_->fnEciSetParam         = getExp("eciSetParam");
    impl_->fnEciGetParam         = getExp("eciGetParam");
    impl_->fnEciSetVoiceParam    = getExp("eciSetVoiceParam");
    impl_->fnEciGetVoiceParam    = getExp("eciGetVoiceParam");
    impl_->fnEciCopyVoice        = getExp("eciCopyVoice");
    impl_->fnEciSetOutputBuffer  = getExp("eciSetOutputBuffer");
    impl_->fnEciRegisterCallback = getExp("eciRegisterCallback");
    impl_->fnEciClearErrors      = getExp("eciClearErrors");
    impl_->fnEciSpeaking         = getExp("eciSpeaking");

    if (impl_->fnEciVersion) {
        memset(impl_->ptr(TMP_BUF_ADDR), 0, 64);
        impl_->callGuest(impl_->mainThread.get(), impl_->fnEciVersion, {TMP_BUF_ADDR});
        impl_->versionStr = impl_->readCString(TMP_BUF_ADDR, 64);
        ELOGI("AOT eciVersion -> '%s'", impl_->versionStr.c_str());
    }

    impl_->eciHandle = impl_->callGuest(impl_->mainThread.get(), impl_->fnEciNew, {});
    ELOGI("AOT eciNew() -> 0x%08x", impl_->eciHandle);
    if (!impl_->eciHandle) {
        impl_->lastError = "eciNew() returned NULL";
        shutdown();
        return false;
    }

    impl_->callGuest(impl_->mainThread.get(), impl_->fnEciRegisterCallback,
                     {impl_->eciHandle, THUNK_ECI_CALLBACK, 0});
    uint32_t setBufOk = impl_->callGuest(impl_->mainThread.get(), impl_->fnEciSetOutputBuffer,
                                         {impl_->eciHandle, PCM_BUF_SAMPLES, PCM_BUF_ADDR});
    ELOGI("AOT eciSetOutputBuffer -> %u", setBufOk);

    impl_->initialized = true;
    return true;
}

void Eloq33Engine::shutdown() {
    std::lock_guard<std::mutex> lk(impl_->synthMtx);
    impl_->stopFlag.store(true);
    if (impl_->initialized && impl_->eciHandle && impl_->fnEciDelete && impl_->mainThread) {
        impl_->callGuest(impl_->mainThread.get(), impl_->fnEciStop, {impl_->eciHandle});
        impl_->callGuest(impl_->mainThread.get(), impl_->fnEciDelete, {impl_->eciHandle});
        impl_->eciHandle = 0;
    }
    impl_->initialized = false;

    for (auto& wh : impl_->spawnedThreads) {
        if (wh && wh->hostThread.joinable()) wh->hostThread.join();
    }
    impl_->spawnedThreads.clear();
    impl_->mainThread.reset();
    impl_->modules.clear();
    impl_->handles.clear();
    impl_->csMap.clear();
    impl_->regHandles.clear();
    impl_->regHklm = RegNode();
    impl_->regHkcu = RegNode();
    impl_->wndClasses.clear();
    impl_->windows.clear();
    impl_->msgQueues.clear();
    impl_->nextHwnd = 0x1001;
    impl_->vmBlocks.clear();
    impl_->nextVmAddr = HEAP_BASE;
    impl_->nextThunkId = 2;
    impl_->thunkAddrByKey.clear();
    impl_->thunkByAddr.clear();
    memset(impl_->threadSlotUsed, 0, sizeof(impl_->threadSlotUsed));
    impl_->tlsUsedMask = 0;

    if (impl_->ram) {
#ifdef _WIN32
        VirtualFree(impl_->ram, 0, MEM_RELEASE);
#else
        munmap(impl_->ram, GUEST_TOTAL_SZ);
#endif
        impl_->ram = nullptr;
    }
}

bool Eloq33Engine::isInitialized() const { return impl_->initialized; }
std::string Eloq33Engine::getVersion() const { return impl_->versionStr; }
std::string Eloq33Engine::getLastError() const { return impl_->lastError; }
std::vector<Eloq33VoiceInfo> Eloq33Engine::getAvailableVoices() const { return impl_->availableVoices; }

void Eloq33Engine::requestStop() {
    impl_->stopFlag.store(true);
    impl_->winCv.notify_all();
}

bool Eloq33Engine::synthesize(const std::string& textUtf8,
                              const Eloq33SynthParams& params,
                              const std::function<bool(const int16_t*, size_t)>& onChunk) {
    std::lock_guard<std::mutex> lk(impl_->synthMtx);
    if (!impl_->initialized || !impl_->eciHandle) {
        impl_->lastError = "Engine not initialized";
        return false;
    }
    impl_->stopFlag.store(false);

    AotThreadCtx* tc = impl_->mainThread.get();

    // 1. Set dialect
    uint32_t curDialect = impl_->callGuest(tc, impl_->fnEciGetParam, {impl_->eciHandle, 9});
    if (curDialect != params.dialectId) {
        impl_->callGuest(tc, impl_->fnEciSetParam, {impl_->eciHandle, 9, params.dialectId});
        impl_->callGuest(tc, impl_->fnEciRegisterCallback, {impl_->eciHandle, THUNK_ECI_CALLBACK, 0});
        impl_->callGuest(tc, impl_->fnEciSetOutputBuffer, {impl_->eciHandle, PCM_BUF_SAMPLES, PCM_BUF_ADDR});
    }

    // 2. Copy preset voice (1..8) into active voice 0
    int vIdx = std::clamp(params.voiceIndex, 1, 8);
    impl_->callGuest(tc, impl_->fnEciCopyVoice, {impl_->eciHandle, (uint32_t)vIdx, 0});

    // 3. Apply voice parameters (Eloquence 3.3 eciSpeed strictly accepts 0..100)
    if (params.useCustomParams) {
        int baseSpd = std::clamp(params.speed, 0, 100);
        float effRate = std::clamp(params.rateScale, 0.25f, 5.0f);
        int targetSpd = std::clamp((int)std::lround(baseSpd + 50.0f * std::log2(effRate)), 0, 100);
        int targetPitch = std::clamp((int)std::lround(params.pitch * params.pitchScale), 0, 100);

        impl_->callGuest(tc, impl_->fnEciSetVoiceParam, {impl_->eciHandle, 0, 1, (uint32_t)std::clamp(params.headSize, 0, 100)});
        impl_->callGuest(tc, impl_->fnEciSetVoiceParam, {impl_->eciHandle, 0, 2, (uint32_t)targetPitch});
        impl_->callGuest(tc, impl_->fnEciSetVoiceParam, {impl_->eciHandle, 0, 3, (uint32_t)std::clamp(params.pitchFluctuation, 0, 100)});
        impl_->callGuest(tc, impl_->fnEciSetVoiceParam, {impl_->eciHandle, 0, 4, (uint32_t)std::clamp(params.roughness, 0, 100)});
        impl_->callGuest(tc, impl_->fnEciSetVoiceParam, {impl_->eciHandle, 0, 5, (uint32_t)std::clamp(params.breathiness, 0, 100)});
        impl_->callGuest(tc, impl_->fnEciSetVoiceParam, {impl_->eciHandle, 0, 6, (uint32_t)targetSpd});
        impl_->callGuest(tc, impl_->fnEciSetVoiceParam, {impl_->eciHandle, 0, 7, (uint32_t)std::clamp(params.volume, 0, 100)});
    } else {
        int baseSpeed = (int)impl_->callGuest(tc, impl_->fnEciGetVoiceParam, {impl_->eciHandle, 0, 6});
        int basePitch = (int)impl_->callGuest(tc, impl_->fnEciGetVoiceParam, {impl_->eciHandle, 0, 2});
        if (baseSpeed < 0 || baseSpeed > 100) baseSpeed = 50;
        if (basePitch < 0 || basePitch > 100) basePitch = 65;

        float effRate = std::clamp(params.rateScale, 0.25f, 5.0f);
        int targetSpd = std::clamp((int)std::lround(baseSpeed + 50.0f * std::log2(effRate)), 0, 100);
        int targetPitch = std::clamp((int)std::lround(basePitch * params.pitchScale), 0, 100);

        impl_->callGuest(tc, impl_->fnEciSetVoiceParam, {impl_->eciHandle, 0, 6, (uint32_t)targetSpd});
        impl_->callGuest(tc, impl_->fnEciSetVoiceParam, {impl_->eciHandle, 0, 2, (uint32_t)targetPitch});
    }

    impl_->activeCallback = onChunk;

    std::string ansi = utf8ToLatin1(textUtf8);
    if (ansi.empty()) {
        impl_->activeCallback = nullptr;
        return true;
    }

    // Pass text directly to Eloquence 3.3 without mid-sentence splitting so prosody and
    // sentence flow stay completely natural. Only split extremely long texts (>3500 chars)
    // at paragraph/sentence boundaries to stay safely within ECI 3.3's internal text buffer.
    constexpr size_t MAX_ECI_CHUNK = 3500;
    std::vector<std::string> chunks;
    {
        size_t pos = 0;
        while (pos < ansi.size()) {
            while (pos < ansi.size() && (ansi[pos] == ' ' || ansi[pos] == '\n' || ansi[pos] == '\r' || ansi[pos] == '\t')) pos++;
            if (pos >= ansi.size()) break;
            if (ansi.size() - pos <= MAX_ECI_CHUNK) {
                chunks.push_back(ansi.substr(pos));
                break;
            }
            size_t cut = std::string::npos;
            size_t searchEnd = std::min(ansi.size(), pos + MAX_ECI_CHUNK);
            // Prefer paragraph or sentence boundary near the end of the chunk
            for (size_t i = searchEnd - 1; i > pos + MAX_ECI_CHUNK / 2; --i) {
                char c = ansi[i];
                if (c == '\n' || c == '.' || c == '!' || c == '?') {
                    cut = i + 1;
                    break;
                }
            }
            if (cut == std::string::npos) {
                for (size_t i = searchEnd - 1; i > pos + MAX_ECI_CHUNK / 2; --i) {
                    if (ansi[i] == ' ') { cut = i + 1; break; }
                }
            }
            if (cut == std::string::npos) cut = searchEnd;
            chunks.push_back(ansi.substr(pos, cut - pos));
            pos = cut;
        }
    }

    for (const auto& phrase : chunks) {
        if (impl_->stopFlag.load()) break;
        impl_->writeCString(TEXT_BUF_ADDR, phrase, TEXT_BUF_MAX);
        impl_->callGuest(tc, impl_->fnEciAddText, {impl_->eciHandle, TEXT_BUF_ADDR});
        impl_->callGuest(tc, impl_->fnEciSynthesize, {impl_->eciHandle});

        bool stoppedViaEci = false;
        while (true) {
            if (impl_->stopFlag.load() && !stoppedViaEci) {
                stoppedViaEci = true;
                impl_->callGuest(tc, impl_->fnEciStop, {impl_->eciHandle});
                while (true) {
                    WinMsg m;
                    uint32_t wndProc = 0;
                    {
                        std::lock_guard<std::mutex> wlk(impl_->winMtx);
                        auto& q = impl_->msgQueues[tc->tid];
                        if (q.empty()) break;
                        m = q.front(); q.erase(q.begin());
                        auto wit = impl_->windows.find(m.hwnd);
                        if (wit != impl_->windows.end()) wndProc = wit->second.wndProc;
                    }
                    if (wndProc) impl_->callGuest(tc, wndProc, {m.hwnd, m.msg, m.wParam, m.lParam});
                }
                break;
            }

            bool dispatched = false;
            while (true) {
                WinMsg m;
                uint32_t wndProc = 0;
                {
                    std::lock_guard<std::mutex> wlk(impl_->winMtx);
                    auto& q = impl_->msgQueues[tc->tid];
                    if (q.empty()) break;
                    m = q.front(); q.erase(q.begin());
                    auto wit = impl_->windows.find(m.hwnd);
                    if (wit != impl_->windows.end()) wndProc = wit->second.wndProc;
                }
                dispatched = true;
                if (wndProc) impl_->callGuest(tc, wndProc, {m.hwnd, m.msg, m.wParam, m.lParam});
                if (impl_->stopFlag.load()) break;
            }

            if (impl_->stopFlag.load()) continue;

            uint32_t speaking = impl_->fnEciSpeaking
                ? (impl_->callGuest(tc, impl_->fnEciSpeaking, {impl_->eciHandle}) & 0xFFu)
                : 0;
            if (!speaking) {
                bool hasMore = false;
                {
                    std::lock_guard<std::mutex> wlk(impl_->winMtx);
                    hasMore = !impl_->msgQueues[tc->tid].empty();
                }
                if (!hasMore) break;
                continue;
            }

            if (!dispatched) {
                std::unique_lock<std::mutex> wlk(impl_->winMtx);
                auto& q = impl_->msgQueues[tc->tid];
                if (q.empty() && !impl_->stopFlag.load()) {
                    impl_->winCv.wait_for(wlk, std::chrono::milliseconds(1), [&]() {
                        return !q.empty() || impl_->stopFlag.load();
                    });
                }
            }
        }
    }

    impl_->activeCallback = nullptr;
    return true;
}
