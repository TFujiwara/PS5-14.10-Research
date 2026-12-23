#!/bin/bash
set -e
# Fix 1: symlink with proper resolution for dirname
if [ ! -f /usr/bin/clang-18 ]; then
  sudo ln -sf /usr/bin/clang /usr/bin/clang-18
  sudo ln -sf /usr/bin/clang++ /usr/bin/clang++-18
  sudo ln -sf /usr/bin/ld.lld-21 /usr/bin/ld.lld-18 2>/dev/null || sudo ln -sf /usr/bin/ld.lld /usr/bin/ld.lld-18
  sudo ln -sf /usr/bin/llvm-ar-21 /usr/bin/llvm-ar-18 2>/dev/null || sudo ln -sf /usr/bin/llvm-ar /usr/bin/llvm-ar-18
fi

CLANG_PATH=$(readlink -f /usr/bin/clang-18)
LLVM_BINDIR=$(dirname $CLANG_PATH)

SDK_REAL=$HOME/ps5-payload-sdk/ps5-payload-sdk
export PS5_PAYLOAD_SDK=$SDK_REAL
export LLVM_BINDIR=$LLVM_BINDIR
export PATH=$SDK_REAL/bin:$PATH

echo "LLVM_BINDIR=$LLVM_BINDIR"

# SQLite — use the SDK's cross-compiler (not system clang)
if [ ! -f "$SDK_REAL/lib/libsqlite3.a" ]; then
  cd /tmp
  curl -L -o sqlite.zip https://www.sqlite.org/2024/sqlite-amalgamation-3460100.zip 2>/dev/null
  rm -rf sqlite-amalgamation-3460100; unzip -q sqlite.zip
  cd sqlite-amalgamation-3460100

  # Use the SDK wrapper for proper cross-compilation
  $SDK_REAL/bin/prospero-clang sqlite3.c -c -I. -DSQLITE_OMIT_LOAD_EXTENSION
  mkdir -p $SDK_REAL/lib $SDK_REAL/include
  $SDK_REAL/bin/prospero-ar rcs libsqlite3.a sqlite3.o
  cp sqlite3.h $SDK_REAL/include/
  cp libsqlite3.a $SDK_REAL/lib/
  echo "sqlite cross-built OK"
fi

# Clone + build kstuff
KS_DIR=$HOME/kstuff-ng
rm -rf $KS_DIR
git clone --depth 1 --recurse-submodules https://github.com/mja00/kstuff-ng.git $KS_DIR 2>&1 | tail -3
cd $KS_DIR
echo "14_23.h: $(ls src/core/offsets/14_23.h 2>/dev/null || echo MISSING)"
echo "FW1423: $(grep -c 'FW(1423)' src/core/core_main.c 2>/dev/null)"

make -j$(nproc) 2>&1 | tail -30

if [ -f kstuff.elf ]; then
  echo "=== BUILD SUCCESS ==="
  ls -la kstuff.elf
  sha256sum kstuff.elf
  cp kstuff.elf /mnt/e/Proyectos/WIP/PS5-1410/kstuff-ng/kstuff_1423.elf
  echo "copied to kstuff-ng/kstuff_1423.elf"
else
  echo "=== BUILD FAILED ==="
  exit 1
fi
