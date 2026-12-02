"""kernel 14.22 dive #5b: worker-side engine of 669 (0x802b59c0 single
dispatch, 0x802b5b40 batch dispatch with flag>>0xc) + the entry-destroy
path 0x80939110 + batch starter 0x805bc880.

This is the code the aio workers run per entry — the 14.10 race locus
(free_queue_entry/fdrop/soclose interplay) lived here. If 14.22/14.23
still has an unbalanced lock-hold-while-sleeping in this engine, a
second-caller wedge (the N19/N20 shape) is the primitive.
"""
import pathlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ELF = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\kernel_1422\kernel_1422.elf').read_bytes()
TEXT_VA = 0xffffffff80210000
TEXT_OFF = 0x10000
TEXT_END = 0xffffffff80ef0000

def va2off(va):
    return TEXT_OFF + (va - TEXT_VA)

md = Cs(CS_ARCH_X86, CS_MODE_64)

TARGETS = [
    (0xffffffff802b59c0, 0x200, 'worker_single_dispatch'),
    (0xffffffff802b5b40, 0x200, 'worker_batch_dispatch'),
    (0xffffffff80939110, 0x100, 'entry_destroy_ref'),
]
out_all = []
for va, span, name in TARGETS:
    off = va2off(va)
    out_all.append(f'==== {name} @ 0x{va:x} ====')
    for insn in md.disasm(ELF[off:off+span], va):
        line = f'0x{insn.address:x}: {insn.mnemonic} {insn.op_str}'
        if insn.mnemonic.startswith(('call', 'j')):
            try:
                t = int(insn.op_str, 16)
                if TEXT_VA <= t < TEXT_END:
                    line += f'   ; -> 0x{t:x}'
            except ValueError:
                pass
        out_all.append(line)
    out_all.append('')

path = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\results\phase24_jail_pfs\aio_worker_side_disasm_14_22_20261202.txt')
path.write_text('\n'.join(out_all), encoding='utf-8')
print('banked ->', path, f'({len(out_all)} lines)')
