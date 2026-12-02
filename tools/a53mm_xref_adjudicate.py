"""kernel 14.22 dive #9: adjudicate the 'a53mm_input_ring = top vector' claim.

Method:
1. find all assert/assert-message strings of a53mm_*.c in .rodata; compute VAs.
2. byte-scan all RIP-relative leas (REX 48/4C 8D modrm&0xC7==0x05 disp32)
   in .text targeting those string VAs -> referencing instruction VAs.
3. classify each referencing code VA readable/CC-hole.
4. disasm +-0x100 around the first few references; look for the lock/unlock
   helper pair seen in 669 (0xffffffff80c08390 / 0xffffffff80c083d0), any
   lock-prefixed instruction, mutex/sx helpers, and command-validation
   compares (the ring is userland-fed).
"""
import pathlib
import re
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ELF = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\kernel_1422\kernel_1422.elf').read_bytes()
TEXT_VA, TEXT_OFF, TEXT_LEN = 0xffffffff80210000, 0x10000, 0xce0000
RODATA_VA, RODATA_OFF = 0xffffffff80ef0000, 0xcf0000
HOLES = [(0x80210090, 0xa1b38), (0x802b1bd0, 0x824ab),
         (0x80334080, 0xe76ea), (0x8041b770, 0x3561b)]

def in_hole(va):
    va &= 0xffffffff
    va |= 0x0000000000000000
    for start, ln in HOLES:
        if start <= va - 0xffffffff00000000 + 0xffffffff00000000 and False:
            pass
    for start, ln in HOLES:
        real = (va >> 32) == 0xffffffff and True
        low = va & 0xffffffff
        pass
    # simpler: holes stored with low 32-bit base; compare low 64-bits - 0xffffffff00000000
    low = va - 0xffffffff00000000
    for start, ln in HOLES:
        if start <= low < start + ln:
            return True
    return False

txt = ELF[TEXT_OFF:TEXT_OFF+TEXT_LEN]
rodoff = ELF[RODATA_OFF:RODATA_OFF+0xda5000]

# 1) collect a53mm assert string VAs
str_targets = []   # (va, snippet)
for m in re.finditer(rb'a53mm_[a-z_]+\.c:[0-9]+', rodoff):
    va = RODATA_VA + m.start()
    str_targets.append((va, m.group().decode()))
print(f'a53mm strings: {len(str_targets)} (e.g. {str_targets[:3]})')

# 2) scan lea rip-relative refs to those VAs
targets = {va for va, _ in str_targets}
refs = []   # (insn_va, target_va)
n = len(txt)
for i in range(n - 7):
    if txt[i] in (0x48, 0x4C) and txt[i+1] == 0x8D and (txt[i+2] & 0xC7) == 0x05:
        disp = int.from_bytes(txt[i+3:i+7], 'little', signed=True)
        tgt = TEXT_VA + i + 7 + disp
        if tgt in targets:
            refs.append((TEXT_VA + i, tgt))
uniq_code = sorted({va for va, _ in refs})
print(f'lea refs to a53mm strings: {len(refs)} from {len(uniq_code)} unique instructions')
print('unique referencing code VAs:')
for va in uniq_code[:40]:
    tag = 'HOLE' if in_hole(va) else 'readable'
    print(f'  0x{va:x} [{tag}]')
nread = sum(1 for va in uniq_code if not in_hole(va))
print(f'readable refs: {nread}/{len(uniq_code)}')

# 3) disasm around first readable references
md = Cs(CS_ARCH_X86, CS_MODE_64)
LOCKED_TX = {0xffffffff80c08390, 0xffffffff80c083d0}
shown = 0
for va in uniq_code:
    if in_hole(va):
        continue
    if shown >= 3:
        break
    shown += 1
    print(f'\n== context @ 0x{va:x} ==')
    off = TEXT_OFF + (va - TEXT_VA) - 0x30
    for insn in md.disasm(ELF[off:off+0xB0], TEXT_VA + (off - TEXT_OFF)):
        if insn.address < va - 0x20:
            continue
        line = f'  0x{insn.address:x}: {insn.mnemonic} {insn.op_str}'
        if insn.mnemonic.startswith(('call', 'j')):
            try:
                t = int(insn.op_str, 16)
                if 0xffffffff80210000 <= t < 0xffffffff80ef0000:
                    mark = ' [LOCKHELPER]' if t in LOCKED_TX else ''
                    line += f' ; -> 0x{t:x}{mark}'
            except ValueError:
                pass
        print(line)

# 4) lock-prefixed instruction census in linked neighborhoods
print('\n== lock-prefix census near all readable refs (0x60 window) ==')
tot_lock = 0
for va in uniq_code:
    if in_hole(va):
        continue
    off = TEXT_OFF + (va - TEXT_VA)
    window = ELF[off-0x60:off+0x60]
    tot_lock += window.count(b'\xf0')
print(f'lock prefixes total across readable ref windows: {tot_lock}')
