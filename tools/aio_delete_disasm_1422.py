"""kernel_1422 dive #4b (post-REA): disassemble _aio_multi_delete real
body (0xffffffff80656ff2, 0x600 bytes) with capstone, resolve call
targets and identify the ao_rem_ids decrement/lock branch.

Answers: was the no-wlock race path (14.10 lapse bug) already closed
in the 14.22 kernel binary?
"""
import pathlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ELF = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\kernel_1422\kernel_1422.elf').read_bytes()
TEXT_VA = 0xffffffff80210000
TEXT_OFF = 0x10000

def va2off(va):
    return TEXT_OFF + (va - TEXT_VA)

BODY = 0xffffffff80656ff2
SPAN = 0x700
boff = va2off(BODY)

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = False

KNOWN = {
    0xffffffff80e1f200: 'log/printf-helper',
    0xffffffff80cf7630: 'arg-helper',
}

out = []
for insn in md.disasm(ELF[boff:boff+SPAN], BODY):
    line = f'0x{insn.address:x}: {insn.mnemonic} {insn.op_str}'
    # resolve direct calls/jumps
    if insn.mnemonic.startswith('call') or insn.mnemonic.startswith('j'):
        try:
            tgt = int(insn.op_str, 16)
        except ValueError:
            tgt = None
        if tgt is not None and TEXT_VA <= tgt < 0xffffffff80ef0000:
            name = KNOWN.get(tgt, '')
            line += f'   ; -> 0x{tgt:x}' + (f' [{name}]' if name else '')
    out.append(line)

path = pathlib.Path(
    r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\results\phase24_jail_pfs\aio_multi_delete_disasm_14_22_20261202.txt')
path.write_text('\n'.join(out), encoding='utf-8')
print(f'{len(out)} instructions -> {path}')
# print the region around any ao-like field ops for immediate eyeball
for ln in out:
    if any(k in ln for k in ('[rbx+0x14]', '[rbx+0x18]', 'lock', 'xchg')):
        print(ln)
