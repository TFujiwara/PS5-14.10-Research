#!/bin/bash
cd $HOME/kstuff-ng
# Revert the sed. The issue: SDK clang calls system ld.bfd which lacks aarch64 emulation.
# Solution: install lld-21 which has aarch64 support, and set LLVM_BINDIR so the SDK
# wrapper scripts find the correct LLVM tools.
# Check if ld.lld-21 exists and supports aarch64:
ls /usr/bin/ld.lld* 2>/dev/null
/usr/bin/ld.lld-21 -m aarch64elf --version 2>&1 | head -2
# The SDK clang wrapper needs LLVM_BINDIR pointing to the LLVM 21 bin dir
# which has ld.lld with aarch64 support
export LLVM_BINDIR=/usr/lib/llvm-21/bin
ls $LLVM_BINDIR/ld.lld 2>/dev/null && echo "ld.lld in llvm-21: OK"
# Revert the Makefile sed
sed -i 's|-fuse-ld=lld --ld-path=/usr/bin/ld.lld -m aarch64elf -Wl,-e,fpkg_write_blob_start|--target=aarch64-none-elf -Wl,-e,fpkg_write_blob_start|' Makefile
echo "=== rebuild with LLVM_BINDIR ==="
LLVM_BINDIR=/usr/lib/llvm-21/bin make -j$(nproc) 2>&1 | tail -20
if [ -f kstuff.elf ]; then
  echo "=== BUILD SUCCESS ==="
  ls -la kstuff.elf
  sha256sum kstuff.elf
  cp kstuff.elf /mnt/e/Proyectos/WIP/PS5-1410/kstuff-ng/kstuff_1423.elf
  echo "copied"
else
  echo "=== FAILED ==="
fi
