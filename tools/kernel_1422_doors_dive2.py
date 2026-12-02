"""kernel_1422 deep dive #2: prologues of the door-candidate handlers.

Targets (14.10 bank rows) -> 14.22 sysent entries:
  632 thr_get_ucontext   (14.10: copies 0x4c0 regs, kernel ptr free)
  633 thr_suspend_ucontext (used by lapse race; 14.23 accepted)
  634 thr_set_ucontext&write? (14.10: 635 = -1 always)   [careful numbering]
  635 thr_set_ucontext   (14.10: returns -1 always -> gate shape?)
  637 set_phys_fmem_limit (14.10: writes caller qword to child+0x280)
  646 + 671 cred bit62-gated family (14.10: gated, unreadable gate)
"""
import pathlib

ELF = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\kernel_1422\kernel_1422.elf').read_bytes()
T = 0xd10da8
E = 24
CALL = 16
TEXT_VA = 0xffffffff80210000
TEXT_OFF = 0x10000

def va2off(va):
    return TEXT_OFF + (va - TEXT_VA)

TARGETS = {632: 'thr_get_ucontext', 633: 'thr_suspend_ucontext',
           634: 'thr_resume_ucontext', 635: 'thr_set_ucontext',
           637: 'set_phys_fmem_limit', 646: 'sys646_bit62',
           671: 'rsrc_class_bit62'}

for i, name in TARGETS.items():
    off = T + i * E
    call = int.from_bytes(ELF[off+CALL:off+CALL+8], 'little')
    toff = va2off(call)
    if ELF[toff] == 0xE9:
        rel = int.from_bytes(ELF[toff+1:toff+5], 'little')
        h = call + 5 + rel
        hoff = va2off(h)
        pro = ELF[hoff:hoff+96]
        print(f'sys {i:3d} {name:22s} handler 0x{h:x}')
        for k in range(0, 88, 16):
            print(f'    +0x{k:02x}: {pro[k:k+16].hex()}')
    else:
        print(f'sys {i:3d} {name:22s} thunk byte 0x{ELF[toff]:02x} (not e9)')
    print()
