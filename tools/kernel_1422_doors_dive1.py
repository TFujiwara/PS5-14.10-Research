"""kernel_1422 deep dive #1: (a) what really follows sysent entry 676;
(b) aio_multi_poll handler static read for the N21 poll/delete interlock.

Part A: dump raw bytes of table region entries 670..695 and classify:
  - if entries 677+ have call pointers into RX .text => real handlers,
    our 'RW dispatch' board note needs correction
  - if the pattern changes (different stride/shape) => second array
    follows; identify it (e.g. sy_debug/syscall arg tables)

Part B: disassemble-lite aio_multi_poll handler (0xffffffff805b9d90)
looking for lock acquire calls (call to known lock symbols) and the
id lookup path: dump first 0x180 bytes as hex + naive instruction scan
for call targets, then resolve targets against neighboring AIO family
handlers (0x5b8680=delete, 0x5bae10=submit) to see if poll calls the
same 'id_rlock' helper.
"""
import pathlib

ELF = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\kernel_1422\kernel_1422.elf').read_bytes()
T = 0xd10da8
E = 24
CALL = 16
TEXT_VA = 0xffffffff80210000
TEXT_END = 0xffffffff80ef0000
TEXT_OFF = 0x10000

def va2off(va):
    return TEXT_OFF + (va - TEXT_VA)

print('== A: sysent tail region, entries 660-695 ==')
for i in range(660, 696):
    off = T + i * E
    b = ELF[off:off+E]
    fields = [int.from_bytes(b[k:k+4], 'little') for k in (0, 4, 8, 12)]
    call = int.from_bytes(b[CALL:CALL+8], 'little')
    in_rx = TEXT_VA <= call < TEXT_END
    print(f'  {i:3d}: f0=0x{fields[0]:08x} f2=0x{fields[2]:08x} call=0x{call:x} '
          f'{"RX" if in_rx else "**NOT-RX**"}')

print()
print('== B: poll/delete/submit handler call-heavy prologue scan ==')
# handlers
HANDLERS = {
    'aio_multi_delete 0x5b8680': 0xffffffff805b8680,
    'aio_multi_poll  0x5b9d90': 0xffffffff805b9d90,
    'aio_multi_submit 0x5bae10': 0xffffffff805bae10,
}
# scan 0x600 bytes for e8 rel32 calls; collect targets
def scan_calls(va_start, span):
    off = va2off(va_start)
    targets = []
    for k in range(span - 5):
        if ELF[off + k] == 0xE8:
            rel = int.from_bytes(ELF[off+k+1:off+k+5], 'little')
            tgt = va_start + k + 5 + rel
            if TEXT_VA <= tgt < TEXT_END:
                targets.append((va_start + k, tgt))
    return targets

callmap = {}
for name, va in HANDLERS.items():
    tg = scan_calls(va, 0x600)
    callmap[name] = tg
    print(f'{name}: {len(tg)} calls in 0x600 bytes')

# find shared call targets (same helper used by two+ handlers)
from collections import Counter
allt = Counter()
for name, tg in callmap.items():
    for _, t in tg:
        allt[t] += 1
shared = [(t, c) for t, c in allt.most_common(15) if c >= 2]
print()
print('shared call targets (>=2 handlers reach the same helper):')
for t, c in shared:
    print(f'  0x{t:x}  x{c}')
    # dump prologue of helper
    hoff = va2off(t)
    pro = ELF[hoff:hoff+24].hex()
    print(f'      prologue: {pro}')

# dump the first 0x80 bytes of the poll handler raw for manual read
poff = va2off(0xffffffff805b9d90)
print()
print('poll handler first 0x80 bytes:')
for i in range(0, 0x80, 16):
    print(f'  +0x{i:02x}: {ELF[poff+i:poff+i+16].hex()}')
