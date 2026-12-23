#!/bin/bash
cd $HOME/kstuff-ng
# Rebuild with FPKG_FW_14_PLUS=1 (raises FPKG policy ceiling to 14.10, and
# enables the kernel-side 14.xx dispatch which covers 14.23's kernel patches)
# Note: FPKG install won't work on 14.23 (no fpkg_profiles entry) but the
# kernel patches + r0run + CFI bypass WILL. That's what we need for now.
make clean 2>/dev/null
FPKG_FW_14_PLUS=1 make -j$(nproc) 2>&1 | tail -20

if [ -f kstuff.elf ]; then
  echo "=== BUILD SUCCESS (FPKG_FW_14_PLUS=1) ==="
  ls -la kstuff.elf
  sha256sum kstuff.elf
  cp kstuff.elf /mnt/e/Proyectos/WIP/PS5-1410/kstuff-ng/kstuff_1423.elf
  echo "copied to kstuff-ng/kstuff_1423.elf"
else
  echo "=== BUILD FAILED ==="
fi
