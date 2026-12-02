"""kernel 14.22 dive #6: (a) resolve 661/665/668 syseht thunks - are they
readable code or CC-hole? (b) disasm the aio-object id allocator
0xffffffff805a24d0 (submit's base-id alloc) + its free sibling, hunting
realloc/copy over-reach in the id-table growth path.
"""
import pathlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ELF = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\kernel_1422\kernel_1422.elf').read_bytes()
TEXT_VA = 0xffffffff80210000
TEXT_OFF = 0x10000
TEXT_END = 0xffffffff80ef0000
HOLES = [(0x80210090, 0xa1b38), (0x802b1bd0, 0x824ab),
         (0x80334080, 0xe76ea), (0x8041b770, 0x3561b)]

def va2off(va):
    return TEXT_OFF + (va - TEXT_VA)

def in_hole(va):
    v = va - 0xffffffff00000000 if (va >> 32) == 0xfffffff0 and False else va - (1 << 64)
    va = va - (1 << 64) if va >= (1 << 64) else va
    va += 0xffffffff00000000
    for start, ln in HOLES:
        if start <= va < start + ln:
            return True
    return False

def thunk_target(va):
    off = va2off(va)
    if ELF[off] != 0xE9:
        return None
    rel = int.from_bytes(ELF[off+1:off+5], 'little')
    return va + 5 + rel

md = Cs(CS_ARCH_X86, CS_MODE_64)
out = []

print('== (a) 661/665/668 resolve ==')
for num, name in ((661, 'aio_multi_wait-ish shared?'), (665, 'batch665'), (668, 'batch668')):
    eoff = 0xd10da8 + num * 24
    call = int.from_bytes(ELF[eoff+16:eoff+24], 'little')
    h = thunk_target(call)
    if h is None:
        print(f'  sys {num} {name}: thunk byte 0x{ELF[va2off(call)]:02x} (not e9)')
        continue
    ho = in_hole(h)
    print(f'  sys {num} {name}: handler 0x{h:x} {"**IN CC-HOLE**" if ho else "READABLE"}')
    out.append((num, name, h, ho))

print()
print('== (b) pool allocator disasm ==')
ALLOC = 0xffffffff805a24d0
GA = not in_hole(ALLOC)
print(f'allocator 0x{ALLOC:x}: {"READABLE" if GA else "HOLE"}')
off = va2off(ALLOC)
SPAN = 0x400
lines = []
for insn in md.disasm(ELF[off:off+SPAN], ALLOC):
    ln = f'0x{insn.address:x}: {insn.mnemonic} {insn.op_str}'
    lines.append(ln)
path = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\results\phase24_jail_pfs\aio_id_alloc_disasm_14_22_20261202.txt')
path.write_text('\n'.join(lines), encoding='utf-8')
print(f'{len(lines)} instructions -> {path}')
print()
print('--- key ops of allocator (cmp/lea [x*8/call targets) ---')
for ln in lines:
    if any(k in ln for k in ('cmp ', 'imul', 'lea    rcx, [r', 'lea    rdx, [r')) and 'rip' not in ln:
        print(ln)
    elif 'call ' in ln:
        print(ln)
