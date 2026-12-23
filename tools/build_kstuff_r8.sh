#!/bin/bash
cd $HOME/kstuff-ng
# LLVM_BINDIR alone doesn't work because prospero-clang is a wrapper that calls
# system ld.bfd directly. The fix: create a symlink /usr/bin/ld.lld that points
# to the LLVM-21 ld.lld which supports aarch64. The SDK clang calls "ld.lld" for
# aarch64 targets.
ls -la /usr/bin/ld.lld 2>/dev/null
if [ ! -f /usr/bin/ld.lld ]; then
  sudo ln -sf /usr/bin/ld.lld-21 /usr/bin/ld.lld
  echo "symlinked ld.lld -> ld.lld-21"
fi
/usr/bin/ld.lld -m aarch64elf --version 2>&1 | head -2
echo "=== rebuild ==="
make -j$(nproc) 2>&1 | tail -20
if [ -f kstuff.elf ]; then
  echo "=== BUILD SUCCESS ==="
  ls -la kstuff.elf
  sha256sum kstuff.elf
  cp kstuff.elf /mnt/e/Proyectos/WIP/PS5-1410/kstuff-ng/kstuff_1423.elf
  echo "copied to kstuff-ng/kstuff_1423.elf"
else
  echo "=== FAILED ==="
fi
