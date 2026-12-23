#!/bin/bash
set -e
echo "=== 1/5 Toolchain check ==="
echo "clang-18: $(which clang-18)"
echo "make: $(which make)"
echo "nproc: $(nproc)"

echo "=== 2/5 PS5 Payload SDK ==="
SDK_DIR="$HOME/ps5-payload-sdk"
if [ ! -d "$SDK_DIR" ] || [ ! -f "$SDK_DIR/bin/cc" ]; then
  echo "downloading SDK..."
  SDK_URL=$(curl -sL https://api.github.com/repos/ps5-payload-dev/sdk/releases/latest | python3 -c 'import sys,json; print(json.load(sys.stdin)["assets"][0]["browser_download_url"])')
  echo "URL: $SDK_URL"
  curl -L -o /tmp/sdk.zip "$SDK_URL" 2>/dev/null
  rm -rf "$SDK_DIR"; mkdir -p "$SDK_DIR"
  cd "$SDK_DIR" && unzip -q /tmp/sdk.zip
fi
export PS5_PAYLOAD_SDK="$SDK_DIR"
echo "SDK at: $SDK_DIR"
ls "$SDK_DIR/bin/" 2>/dev/null | head -5

echo "=== 3/5 SQLite for PS5 ==="
if [ ! -f "$SDK_DIR/lib/libsqlite3.a" ]; then
  cd /tmp
  curl -L -o sqlite.zip https://www.sqlite.org/2024/sqlite-amalgamation-3460100.zip 2>/dev/null
  rm -rf sqlite-amalgamation-3460100; unzip -q sqlite.zip
  cd sqlite-amalgamation-3460100
  $SDK_DIR/bin/cc sqlite3.c -c -I. -DSQLITE_OMIT_LOAD_EXTENSION
  mkdir -p "$SDK_DIR/lib" "$SDK_DIR/include"
  ar rcs libsqlite3.a sqlite3.o
  cp sqlite3.h "$SDK_DIR/include/"
  cp libsqlite3.a "$SDK_DIR/lib/"
  echo "sqlite built"
else
  echo "sqlite already present"
fi

echo "=== 4/5 Clone kstuff-ng ==="
KS_DIR="$HOME/kstuff-ng"
rm -rf "$KS_DIR"
git clone --depth 1 --recurse-submodules https://github.com/mja00/kstuff-ng.git "$KS_DIR" 2>&1 | tail -3
cd "$KS_DIR"
echo "14_23.h: $(ls src/core/offsets/14_23.h 2>/dev/null || echo MISSING)"
echo "FW1423 count: $(grep -c 'FW(1423)' src/core/core_main.c 2>/dev/null)"

echo "=== 5/5 Build ==="
make -j$(nproc) 2>&1 | tail -30

if [ -f kstuff.elf ]; then
  echo "=== BUILD SUCCESS ==="
  ls -la kstuff.elf
  sha256sum kstuff.elf
  cp kstuff.elf /mnt/e/Proyectos/WIP/PS5-1410/kstuff-ng/kstuff_1423.elf
  echo "copied to /mnt/e/Proyectos/WIP/PS5-1410/kstuff-ng/kstuff_1423.elf"
else
  echo "=== BUILD FAILED ==="
  exit 1
fi
