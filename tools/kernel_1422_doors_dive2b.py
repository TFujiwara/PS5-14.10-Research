"""kernel_1422 deep dive #2 (post-N21): the two doors queued in dive 1.

Door 1: gate helper at 0xffffffff80811680 (named by sys 646's first
call). Read its whole body, identify gate entry check: bit-side,
register binding, credential block offset. Answer: bypass route? Is
bit-62 check on cred+0x60 with an early-return for selector 0?

Door 2: sysent tail array past entry 676 (samples 0xd10da8+677*24 =
0xd10e10 onward). Handle as a DIFFERENT stride: find LOS entry count
and real ends. Try stride match with FreeBSD sysent (24B) continuation
VS a two-array pattern (cal entries + debug names).

Plus door 3 (queued from dive 1): the evf_wait handler body at
0xffffffff80ddb460 — tailq/cv path used by the lapse ENLARGE chain.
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

def disasm_hint(vrange):
    """very small instruction interpreter for the common
    half-prologues we've seen. Not a real disassembler."""
    return None

print('== DOOR 1: gate helper 0xffffffff80811680 full body (0x200 bytes) ==')
off = va2off(0xffffffff80811680)
for k in range(0, 0x200, 16):
    print(f'  +0x{k:02x}: {ELF[off+k:off+k+16].hex()}')

print()
print('== DOOR 2: sysent tail array, bytes 0xd10e10.. = entry 677 onward ==')
# raw bytes for a few entries beyond 676:
for i in range(677, 697):
    eoff = T + i * E
    b = ELF[eoff:eoff+E]
    print(f'  {i:3d}: {b.hex()}')

print()
print('== DOOR 3: evf_wait body — first 0x140 bytes ==')
off = va2off(0xffffffff80ddb460)
for k in range(0, 0x140, 16):
    print(f'  +0x{k:02x}: {ELF[off+k:off+k+16].hex()}')
