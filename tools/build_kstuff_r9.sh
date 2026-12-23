#!/bin/bash
cd $HOME/kstuff-ng
# The SDK clang wrapper resolves ld.bfd (system GCC linker) instead of ld.lld.
# The problem is that the clang wrapper script uses LLVM_BINDIR but then clang
# internally picks ld.bfd for aarch64 based on its internal defaults.
# The real fix: use -fuse-ld=lld which tells clang to look for ld.lld in its
# own toolchain path (which goes through LLVM_BINDIR).
# But we tried that and it said "unknown argument -m". So the clang 21 syntax
# for specifying emulation is different.
# Simplest guaranteed fix: replace the Makefile's aarch64 ld line to use
# ld.lld DIRECTLY as the linker (not via clang):
sed -i 's|$(FPKG_A53_LD) --target=aarch64-none-elf -Wl,-e,fpkg_write_blob_start -Wl,-Ttext,0 -nostdlib -o $(FPKG_BUILD)/fpkg_bootstrap_worker.elf $(FPKG_BUILD)/fpkg_bootstrap_worker.o|/usr/bin/ld.lld -m aarch64elf -e fpkg_write_blob_start -Ttext 0 --noinhibit-exec -o $(FPKG_BUILD)/fpkg_bootstrap_worker.elf $(FPKG_BUILD)/fpkg_bootstrap_worker.o|' Makefile
echo "=== patched Makefile aarch64 ld line ==="
grep -n "fpkg_bootstrap_worker.elf" Makefile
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
