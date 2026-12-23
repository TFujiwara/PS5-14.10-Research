#!/bin/bash
cd $HOME/kstuff-ng
make -j$(nproc) 2>&1 | tail -35
if [ -f kstuff.elf ]; then
  echo "=== BUILD SUCCESS ==="
  ls -la kstuff.elf
  sha256sum kstuff.elf
  cp kstuff.elf /mnt/e/Proyectos/WIP/PS5-1410/kstuff-ng/kstuff_1423.elf
  echo "copied to kstuff_1423.elf"
else
  echo "=== BUILD FAILED ==="
  exit 1
fi
