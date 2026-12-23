#!/bin/bash
cd $HOME/kstuff-ng
# The --target flag is a clang option, not gcc. Use the SDK clang but with
# LLVM_BINDIR set so it finds the right ld. Or use ld.lld directly with
# aarch64 emulation.
# Simplest: use the SDK clang but set LDFLAGS to point to the aarch64 ld
sed -i 's|FPKG_A53_LD := /usr/bin/aarch64-linux-gnu-gcc|FPKG_A53_LD := $(PS5_PAYLOAD_SDK)/bin/clang|' Makefile
# And add LDFLAGS for the aarch64 emulation via -fuse-ld
grep -n "FPKG_A53_LD" Makefile
# Actually, let's just use ld.lld with the right emulation flag:
# ld.lld -m aarch64linux
# Better: patch the Makefile to use ld.lld directly with -m flag
sed -i 's|--target=aarch64-none-elf -Wl,-e,fpkg_write_blob_start|-fuse-ld=lld --ld-path=/usr/bin/ld.lld -m aarch64elf -Wl,-e,fpkg_write_blob_start|' Makefile
echo "=== rebuild ==="
make -j$(nproc) 2>&1 | tail -20
if [ -f kstuff.elf ]; then
  echo "=== BUILD SUCCESS ==="
  ls -la kstuff.elf
  sha256sum kstuff.elf
  cp kstuff.elf /mnt/e/Proyectos/WIP/PS5-1410/kstuff-ng/kstuff_1423.elf
  echo "copied"
else
  echo "=== FAILED ==="
fi
