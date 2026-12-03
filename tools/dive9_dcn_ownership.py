"""kernel 14.22 dive #9: DCN ownership validation — the last two pieces.

Targets:
- 0x80475510: 'validate_ptr' (the PFS-authcode pointer check — the bank
  never read it; if it validates KERNEL-VA range, the +0x140 field is
  a kernel-internal layout field, not a userland-controlled thing).
- 0x80658740: the mismatch→panic helper (already presumed the CFI-style
  response — confirm shape so we can name it).
- 0x9c0610: the DCN 'register_internal' — the SBL mailbox submission;
  if it copies into a kernel msg struct via copyin with userland limiter
  (or validates参 pointers), the DCN path has an SBL-side ownership
  check (bank shape) or not.
- 0x807ad530 with full context: does it dereference input_ptr beyond
  word 0, or does it only check size windows?
"""
import pathlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ELF = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\kernel_1422\kernel_1422.elf').read_bytes()
TEXT_VA, TEXT_OFF = 0xffffffff80210000, 0x10000
TEXT_END = 0xffffffff80ef0000

def va2off(va):
    return TEXT_OFF + (va - TEXT_VA)

md = Cs(CS_ARCH_X86, CS_MODE_64)
lines_of = {}

TARGETS = [
    ('validate_ptr', 0xffffffff80475510, 0x200),
    ('mismatch_panic_helper', 0xffffffff80658740, 0x180),
    ('dcn_register_internal', 0xffffffff809c0610, 0x400),
    ('dcn_validate_dcn_header', 0xffffffff807ad530, 0x280),
]
for name, va, span in TARGETS:
    off = va2off(va)
    lines = []
    for ins in md.disasm(ELF[off:off+span], va):
        ln = f'0x{ins.address:x}: {ins.mnemonic} {ins.op_str}'
        if ins.mnemonic.startswith(('call', 'j')):
            try:
                t2 = int(ins.op_str, 16)
                if TEXT_VA <= t2 < TEXT_END:
                    ln += f'   ; -> 0x{t2:x}'
            except ValueError:
                pass
        lines.append(ln)
    lines_of[name] = lines
    p = pathlib.Path(rf'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\results\phase24_jail_pfs\dive9_{name}_disasm_14_22_20261203.txt')
    p.write_text('\n'.join(lines), encoding='utf-8')
    print(f'{name}: {len(lines)} insns -> {p.name}')
