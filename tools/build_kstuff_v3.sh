#!/bin/bash
set -e
# SDK needs clang-18; Ubuntu 26.04 has clang-21 — check for clang-18
CLANG18=$(which clang-18 2>/dev/null || echo "")
echo "clang-18: $CLANG18"

# If no clang-18, try to symlink clang-21 as clang-18 (the SDK checks version)
if [ -z "$CLANG18" ]; then
  echo "clang-18 not found, checking available clang versions..."
  ls /usr/bin/clang* 2>/dev/null
  echo "Creating symlink clang-18 -> clang"
  sudo ln -sf /usr/bin/clang /usr/bin/clang-18 2>/dev/null || true
  sudo ln -sf /usr/bin/clang++ /usr/bin/clang++-18 2>/dev/null || true
  sudo ln -sf /usr/bin/ld.lld /usr/bin/ld.lld-18 2>/dev/null || true
  sudo ln -sf /usr/bin/llvm-ar /usr/bin/llvm-ar-18 2>/dev/null || true
  CLANG18=/usr/bin/clang-18
fi

SDK_REAL=$HOME/ps5-payload-sdk/ps5-payload-sdk
export PS5_PAYLOAD_SDK=$SDK_REAL
export LLVM_BINDIR=$(dirname $(which clang-18 2>/dev/null || which clang))
export PATH=$SDK_REAL/bin:$PATH
echo "LLVM_BINDIR=$LLVM_BINDIR"
echo "PS5_PAYLOAD_SDK=$SDK_REAL"

# Verify SDK cc works now
$SDK_REAL/bin/clang --version 2>&1 | head -2

# SQLite
if [ ! -f "$SDK_REAL/lib/libsqlite3.a" ]; then
  cd /tmp
  curl -L -o sqlite.zip https://www.sqlite.org/2024/sqlite-amalgamation-3460100.zip 2>/dev/null
  rm -rf sqlite-amalgamation-3460100; unzip -q sqlite.zip
  cd sqlite-amalgamation-3460100
  $SDK_REAL/bin/clang sqlite3.c -c -I. -DSQLITE_OMIT_LOAD_EXTENSION --target=x86_64-pc-freebsd13
  mkdir -p $SDK_REAL/lib $SDK_REAL/include
  ar rcs libsqlite3.a sqlite3.o
  cp sqlite3.h $SDK_REAL/include/
  cp libsqlite3.a $SDK_REAL/lib/
  echo "sqlite built OK"
fi

# Clone + build kstuff
KS_DIR=$HOME/kstuff-ng
rm -rf $KS_DIR
git clone --depth 1 --recurse-submodules https://github.com/mja00/kstuff-ng.git $KS_DIR 2>&1 | tail -3
cd $KS_DIR
echo "14_23.h: $(ls src/core/offsets/14_23.h 2>/dev/null || echo MISSING)"
echo "FW1423: $(grep -c 'FW(1423)' src/core/core_main.c 2>/dev/null)"

make -j$(nproc) 2>&1 | tail -25

if [ -f kstuff.elf ]; then
  echo "=== BUILD SUCCESS ==="
  ls -la kstuff.elf
  sha256sum kstuff.elf
  cp kstuff.elf /mnt/e/Proyectos/WIP/PS5-1410/kstuff-ng/kstuff_1423.elf
  echo "copied"
else
  echo "=== BUILD FAILED ==="
  exit 1
fi
