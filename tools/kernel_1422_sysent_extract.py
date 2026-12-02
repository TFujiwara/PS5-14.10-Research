"""PS5 14.22 kernel sysent extractor — finds the sysent table and the
AIO-entry kernel addresses the lapse exploit needs.

Strategy (no symbols): the sysent table is a dense array of fixed-size
records. FreeBSD's sysent struct on this kernel is {sy_narg(1B?), sy_call
(ptr), sy_thrcnt(4B), sy_flags(4B)} = 24 or 32 bytes per entry. We detect
it by searching for a long run of records where field-1 (sy_call) is a
kernel-text pointer (0xffffffff80210000..0xffffffff80eeffff = .text range
from the ELF phdrs) and the surrounding entries are also text pointers.
FreeBSD's sysent also has a distinctive sorted pattern around index 0-3
(syscall/nosys/cexit/...). We validate by checking that entry 1 (nosys)
points to the shared nosys stub — a single address that appears MANY
times in the table.
"""
import pathlib, struct, sys, json

ELF = r'E:\Proyectos\WIP\PS5-1410\kernel_1422\kernel_1422.elf'
data = pathlib.Path(ELF).read_bytes()

# from phdr analysis: .text RX off=0x10000 vaddr=0xffffffff80210000 size=0xce0000
TEXT_OFF = 0x10000
TEXT_VA = 0xffffffff80210000
TEXT_LEN = 0xce0000

def off_to_va(off): return TEXT_VA + (off - TEXT_OFF)
def va_to_off(va):
    if TEXT_VA <= va < TEXT_VA + TEXT_LEN:
        return TEXT_OFF + (va - TEXT_VA)
    return None

print('== step 1: locate candidate sysent tables ==')
# sysent struct size candidates: 24 and 32 bytes; sy_call at +8 or +8
for ESIZE, CALL_OFF in [(32, 8), (24, 8), (32, 16), (24, 16)]:
    # slide through .data and rw segments looking for a run where every
    # ESIZE-th entry has field[CALL_OFF] inside .text VA
    hits = 0
    best_run = 0
    best_run_start = None
    run = 0
    for off in range(0xcf0000, 0x1a95000, ESIZE):
        p_call = data[off + CALL_OFF:off + CALL_OFF + 8]
        if len(p_call) < 8: break
        va = int.from_bytes(p_call, 'little')
        if va is None: continue
        in_text = TEXT_VA <= va < TEXT_VA + TEXT_LEN
        if in_text:
            run += 1
            if run > best_run:
                best_run = run
                best_run_start = off - (run - 1) * ESIZE
        else:
            if run >= 500 and best_run is not None:
                hits += 1
                break
            run = 0
    print(f'  ESIZE={ESIZE} CALL@+{CALL_OFF}: best_run={best_run} at file_off=0x{best_run_start:x}' if best_run_start else f'  ESIZE={ESIZE} CALL@+{CALL_OFF}: no run')

print()
print('== step 2: pick the best candidate and dump entries ==')
