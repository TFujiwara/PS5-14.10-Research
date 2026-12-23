#!/bin/bash
cd $HOME/kstuff-ng
# The aarch64 link uses SDK clang which invokes system ld.bfd (x86_64 only).
# Fix: point the aarch64 link to the aarch64-linux-gnu-ld we just installed.
sed -i 's|FPKG_A53_LD := $(PS5_PAYLOAD_SDK)/bin/clang|FPKG_A53_LD := /usr/bin/aarch64-linux-gnu-gcc|' Makefile
grep -n "FPKG_A53_LD" Makefile
echo "=== rebuild ==="
make -j$(nproc) 2>&1 | tail -25
if [ -f kstuff.elf ]; then
  echo "=== BUILD SUCCESS ==="
  ls -la kstuff.elf
  sha256sum kstuff.elf
  cp kstuff.elf /mnt/e/Proyectos/WIP/PS5-1410/kstuff-ng/kstuff_1423.elf
  echo "copied to kstuff-ng/kstuff_1423.elf"
else
  echo "=== STILL FAILED ==="
fi
