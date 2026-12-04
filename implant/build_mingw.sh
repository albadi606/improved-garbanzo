#!/bin/sh
# Build implant.dll with MinGW-w64 (x86_64 target).
# Install e.g.: choco install mingw   (or use MSYS2's x86_64 gcc)
CC=x86_64-w64-mingw32-gcc
command -v "$CC" >/dev/null 2>&1 || { echo "[!] $CC not found on PATH"; exit 1; }
"$CC" -O2 -shared -o implant.dll implant.c -Wl,exports.def \
    -lwinhttp -luser32 -lgdi32 -ladvapi32 -static
[ $? -eq 0 ] && echo "[ok] built implant.dll" || exit 1
