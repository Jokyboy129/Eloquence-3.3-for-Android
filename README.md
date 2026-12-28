# Eloquence 3.3 for Android

Native **ARM64 (`arm64-v8a`)** Android `TextToSpeechService` for **IBM ViaVoice Outloud / ETI Eloquence 3.3**, powered by a static **x86-32 → C AOT recompiler** and lightweight Win32 runtime shim.

- **Package ID:** `net.strassertech.eloquence33`
- **Version:** `1.0`
- **License:** Apache License 2.0 (see [LICENSE](LICENSE))

## Features

- **100% Native ARM64 Execution (No Emulator / No JIT):** Lifts the 1997 Borland C++ 5.0 32-bit x86 DLLs (`cw3220mt.dll`, `eci32d.dll`, and language `.syn` modules) ahead-of-time into C compiled with Android NDK Clang (`arm64-v8a`, 16 KB ELF page-aligned for Pixel 10 and modern 64-bit-only Android devices).
- **Bit-Accurate Native 11,025 Hz PCM Audio:** Direct hardware `double` x87 math with exact `FPREM` octant flags and authentic Klatt formant output matching the original Windows SAPI4 engine.
- **Screenreader-Grade Responsiveness:** ~10–20 ms first-audio synthesis latency, instant interruption (`onStop`) without Android `BlockingAudioTrack` sleep stalls, full system/screenreader speech-rate & pitch support, and TalkBack-friendly snapped sliders.
- **6 Languages / 48 Voices:** English (US), English (UK), German, French, Spanish, and Italian — with authentic per-voice preset parameters loaded when customizing ECI voice controls.

## Legal / Assets Notice

This repository contains **only** the open-source Android TTS app, Win32 runtime shim, and static x86-32 → C AOT recompiler under the **Apache 2.0** license.

**No proprietary IBM ViaVoice / ETI Eloquence 3.3 binaries (`.dll`, `.syn`) or lifted code (`native/aot_gen/`) are included.** To build the APK, supply your own legally obtained Eloquence 3.3 files.

## Building from Source

### Prerequisites
- Python 3.10+ with `iced-x86`:
  ```bash
  pip install iced-x86
  ```
- Android SDK & NDK (tested with SDK 36, NDK 27.3, CMake 3.22.1, JDK 17+)
- Your own local Eloquence 3.3 installation directory containing:
  - `cw3220mt.dll`, `eci32d.dll`
  - `deu.syn`, `enu.syn`, `eng.syn`, `esp.syn`, `fra.syn`, `ita.syn`

### 1. Lift Binaries & Prepare Assets
```bash
python tools/prepare_eloq33.py --eloq-dir "C:\ViaVoice\TTS\Eloq"
```
This copies the `.dll`/`.syn` data files into `app/src/main/assets/eloq33/` and generates the native C translation units in `native/aot_gen/`.

### 2. Optional Release Signing
Configure signing credentials in `local.properties` (gitignored) or environment variables:
```properties
RELEASE_STORE_FILE=/path/to/release.jks
RELEASE_STORE_PASSWORD=your-store-password
RELEASE_KEY_ALIAS=your-key-alias
RELEASE_KEY_PASSWORD=your-key-password
```

### 3. Build the APK
```bash
./gradlew assembleRelease
```
The built APK is output to `app/build/outputs/apk/release/app-release.apk`.

## Architecture

- `tools/x86_to_c.py` — Recursive-descent PE x86-32 + x87 → C static recompiler using `iced-x86`, with `.reloc`-guided jump-table recovery and zero-duplication `_setjmp`/`_longjmp` return-site trampolines.
- `native/aot_cpu.h` — Inline x86-32 ALU/flags, direct flat guest memory access, and native hardware `double` x87 FPU implementation.
- `native/eloq33_aot.cpp` — O(1) indirect dispatch table, fixed-base PE section/IAT loader, Win32 API shim (`KERNEL32`, `ADVAPI32` in-memory registry, `USER32` window/message pump, `WINMM`, `OLE32`), and streaming ECI synthesis driver.
- `app/src/main/cpp/eloq33_jni.cpp` — JNI bridge returning native 11,025 Hz 16-bit mono PCM chunks and per-voice presets.
- `app/src/main/java/com/jakob/eloquence33/` — Android `TextToSpeechService`, engine manager, and Jetpack Compose UI.
