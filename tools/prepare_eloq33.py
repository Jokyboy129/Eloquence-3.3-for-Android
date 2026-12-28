#!/usr/bin/env python3
"""
Prepare Eloquence 3.3 binaries for native ARM64 Android builds.

Copies the required Eloquence 3.3 runtime DLLs and language .syn files from a
user-supplied local Eloquence 3.3 directory into app/src/main/assets/eloq33/
and lifts all 8 x86-32 PE binaries into native C in native/aot_gen/.
"""

import argparse
import os
import shutil
import sys

from x86_to_c import generate_c

MODULES = [
    ("cw3220mt.dll", "cw3220mt", 0x00400000, 150),
    ("eci32d.dll",   "eci32d",   0x00500000, 150),
    ("deu.syn",      "deu",      0x00600000, 120),
    ("enu.syn",      "enu",      0x00800000, 120),
    ("eng.syn",      "eng",      0x00A00000, 120),
    ("esp.syn",      "esp",      0x00C00000, 120),
    ("fra.syn",      "fra",      0x00E00000, 120),
    ("ita.syn",      "ita",      0x01000000, 120),
]


def find_ci(directory: str, filename: str) -> str | None:
    target = filename.lower()
    for entry in os.listdir(directory):
        if entry.lower() == target:
            return os.path.join(directory, entry)
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="Prepare Eloquence 3.3 assets and AOT C sources.")
    ap.add_argument(
        "--eloq-dir",
        required=True,
        help="Path to local Eloquence 3.3 folder containing cw3220mt.dll, eci32d.dll, and *.syn files",
    )
    args = ap.parse_args()

    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    assets_dir = os.path.join(repo_root, "app", "src", "main", "assets", "eloq33")
    aot_dir = os.path.join(repo_root, "native", "aot_gen")
    os.makedirs(assets_dir, exist_ok=True)
    os.makedirs(aot_dir, exist_ok=True)

    # Clear old generated sources
    for f in os.listdir(aot_dir):
        if f.endswith((".c", ".h")):
            os.remove(os.path.join(aot_dir, f))

    for filename, mod_name, base_addr, chunk_sz in MODULES:
        src = find_ci(args.eloq_dir, filename)
        if not src:
            print(f"ERROR: Missing required file '{filename}' in {args.eloq_dir}", file=sys.stderr)
            return 1
        dst = os.path.join(assets_dir, filename.lower())
        shutil.copy2(src, dst)
        generate_c(src, mod_name, base_addr, aot_dir, funcs_per_file=chunk_sz)

    print("\nDone! You can now build the Android APK with: ./gradlew assembleRelease")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
