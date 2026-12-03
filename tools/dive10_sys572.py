"""kernel 14.22 dive #10: sys_virtual_query handler 0xffffffff80ce2730
full decode — the exact arg order, the gap-branch trigger, and the
pid-registry gates (cb8be0 / cb8438) shape.

Goal: derive the EXACT userland call shape that reaches the gap branch
(the P3-doc stale-stack leak candidate), and determine whether the game
process can satisfy the pid gates.
"""
import pathlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ELF = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\kernel_1422\kernel_1422.elf').read_bytes()
TEXT_VA, TEXT_OFF = 0xffffffff80210000, 0x10000
TEXT_END = 0xffffffff80ef0000

def va2off(va):
    return TEXT_OFF + (va - TEXT_VA)

md = Cs(CS_ARCH_X86, CS_MODE_64)

HANDLER = 0xffffffff80ce2730
SPAN = 0x300
off = va2off(HANDLER)
out = []
for ins in md.disasm(ELF[off:off+SPAN], HANDLER):
    ln = f'0x{ins.address:x}: {ins.mnemonic} {ins.op_str}'
    if ins.mnemonic.startswith(('call', 'j')):
        try:
            t = int(ins.op_str, 16)
            if TEXT_VA <= t < TEXT_END:
                ln += f'   ; -> 0x{t:x}'
        except ValueError:
            pass
    out.append(ln)

path = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\results\phase24_jail_pfs\sys_572_handler_disasm_14_22_20261203.txt')
path.write_text('\n'.join(out), encoding='utf-8')
print(f'{len(out)} insns -> {path.name}')
print()
print('\n'.join(out[:110]))
