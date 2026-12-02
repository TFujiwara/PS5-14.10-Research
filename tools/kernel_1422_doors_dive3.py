"""kernel_1422 deep dive #3: bit-62 gate family full bodies + gated-syscall
call maps + the tail-array decode.

Dive2b decoded the family at 0x80811680 as tiny predicates: shr 62/61/60,
mask 0xfff, cmp [rdi+0x58],3, and a capability-compare with 0x1f1000.
This dive:
1. scans each gated syscall's first 0x100 bytes for e8 calls and maps
   which gate helper each one uses.
2. dumps each distinct gate helper's FULL body (they are tiny).
3. re-reads the tail array past sysent 676 with the alternating-stride
   insight: the even entries carry (ptr, 8, thunk) and the odd entries
   (ptr, -1, RW) — dump entries 677-707 with BOTH strides resolved, and
   resolve the even thunks (0x804657c8..f0 cluster) to their handlers.
"""
import pathlib
import struct as st

ELF = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\kernel_1422\kernel_1422.elf').read_bytes()
T = 0xd10da8
E = 24
CALL = 16
TEXT_VA = 0xffffffff80210000
TEXT_OFF = 0x10000

def va2off(va):
    return TEXT_OFF + (va - TEXT_VA)

def thunk_target(va):
    off = va2off(va)
    if ELF[off] != 0xE9:
        return None
    rel = int.from_bytes(ELF[off+1:off+5], 'little')
    return va + 5 + rel

print('== 1. gated-syscall -> gate-helper call map ==')
GATED = {618: 'sys618', 646: 'sys646', 671: 'rsrc_class', 645: 'sys645',
         640: 'sys640', 641: 'sys641', 642: 'sys642'}
gate_helpers = set()
for num, name in sorted(GATED.items()):
    off = T + num * E
    call = int.from_bytes(ELF[off+CALL:off+CALL+8], 'little')
    h = thunk_target(call)
    if h is None:
        print(f'  sys {num}: no thunk')
        continue
    hoff = va2off(h)
    calls = []
    for k in range(0x100):
        if ELF[hoff+k] == 0xE8:
            rel = int.from_bytes(ELF[hoff+k+1:hoff+k+5], 'little')
            tgt = h + k + 5 + rel
            if TEXT_VA <= tgt < 0xffffffff80ef0000:
                calls.append(tgt)
    gate_helpers.update(calls[:3])
    print(f'  sys {num:3d} {name:12s} handler 0x{h:x} first calls: '
          + ', '.join(f'0x{c:x}' for c in calls[:3]))

print()
print('== 2. distinct gate helper bodies ==')
# dive2b showed the family layout: a run of 32-byte predicate stubs
# starting near 0x80811680. Dump the whole run 0x80811680..+0x1000 as
# structured records (each 55 48 89 e5-prefixed).
base = 0xffffffff80811680
off = va2off(base)
FOUND = []
i = 0
while i < 0x1000:
    o = off + i
    if ELF[o] == 0x55 and ELF[o+1] == 0x48 and ELF[o+2] == 0x89 and ELF[o+3] == 0xE5:
        # measure to next 554889e5 or 0xCC padding
        length = 0
        while length < 0x40:
            if (ELF[o+length] == 0x55 and ELF[o+length+1] == 0x48
                    and ELF[o+length+2] == 0x89 and ELF[o+length+3] == 0xE5):
                break
            length += 1
        body = ELF[o:o+length]
        if len(body) > 8:
            FOUND.append((base + i, body))
        i += max(length, 16)
    else:
        i += 1
print(f'  {len(FOUND)} predicate stubs in the family run:')
for va, body in FOUND[:40]:
    print(f'  0x{va:x}: {body.hex()}')

print()
print('== 3. tail array past 676, both strides resolved ==')
for num in range(677, 708):
    off = T + num * E
    b = ELF[off:off+E]
    ptr = int.from_bytes(b[0:8], 'little')
    f2 = int.from_bytes(b[8:12], 'little')
    call = int.from_bytes(b[CALL:CALL+8], 'little')
    tag = 'RW' if ptr >= 0xffffffff81c95000 else ('RX' if ptr >= TEXT_VA else 'data')
    t = thunk_target(call) if tag == 'RX' else None
    print(f'  {num:3d}: sym=0x{ptr:x}({tag}) f2=0x{f2:x} call=0x{call:x}'
          + (f' -> handler 0x{t:x}' if t else ''))
