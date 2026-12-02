"""kernel 14.22 dive #7: the lethal trio bodies — sys 661 (0x805b8670),
665 (0x805ba410), 668 (0x805b8660), readable region 0x805b8600..0x805b8700
plus their stretched spans. Also batch sibling 666 (0x805b9490?) — check
sysent for its real handler too.
"""
import pathlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ELF = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\kernel_1422\kernel_1422.elf').read_bytes()
TEXT_VA = 0xffffffff80210000
TEXT_OFF = 0x10000
TEXT_END = 0xffffffff80ef0000
T = 0xd10da8

def va2off(va):
    return TEXT_OFF + (va - TEXT_VA)

def thunk_target(va):
    off = va2off(va)
    if ELF[off] != 0xE9:
        return None
    rel = int.from_bytes(ELF[off+1:off+5], 'little')
    return va + 5 + rel

md = Cs(CS_ARCH_X86, CS_MODE_64)
targets = {}
for num in (661, 665, 666, 668):
    eoff = T + num * 24
    call = int.from_bytes(ELF[eoff+16:eoff+24], 'little')
    h = thunk_target(call)
    if h:
        targets[num] = h
print('targets:', {k: f'0x{v:x}' for k, v in targets.items()})

# disassemble each up to the next entry (they're adjacent) or 0x300
out_all = []
order = sorted(targets.items(), key=lambda kv: kv[1])
for (num, h) in order:
    idx = order.index((num, h))
    nxt = order[idx+1][1] if idx+1 < len(order) else h + 0x200
    span = min(nxt - h, 0x400)
    off = va2off(h)
    out_all.append(f'==== sys {num} @ 0x{h:x} (span 0x{span:x}) ====')
    for insn in md.disasm(ELF[off:off+span], h):
        ln = f'0x{insn.address:x}: {insn.mnemonic} {insn.op_str}'
        if insn.mnemonic.startswith(('call', 'j')):
            try:
                t = int(insn.op_str, 16)
                if TEXT_VA <= t < TEXT_END:
                    ln += f'   ; -> 0x{t:x}'
            except ValueError:
                pass
        out_all.append(ln)
    out_all.append('')

path = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\results\phase24_jail_pfs\aio_lethal_trio_disasm_14_22_20261202.txt')
path.write_text('\n'.join(out_all), encoding='utf-8')
print(f'banked -> {path} ({len(out_all)} lines)')
