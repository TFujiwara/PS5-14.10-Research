"""Resolve the PS5 14.22 kernel syscall thunks: read the sysent fields,
follow each sy_call thunk (e9 rel32) to its real handler, and dump the
handler prologue for signature analysis.

Context: N17 called evf_create with permuted args (name, flags, 0) while
lapse calls evf_create(name, 0, flags). Need sy_narg and the handler's
arg validation to discriminate 'syscall gated on 14.23' from
'probe called it wrong'.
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


def entry(i):
    off = T + i * E
    b = ELF[off:off + E]
    fields = [int.from_bytes(b[k:k+4], 'little') for k in range(0, 16, 4)]
    call = int.from_bytes(b[CALL:CALL+8], 'little')
    return fields, call


TARGETS = {
    538: 'evf_create',
    539: 'evf_delete',
    540: 'evf_lookup',
    543: 'evf_wait',
    544: 'evf_set',
    545: 'evf_clear',
    662: 'aio_multi_delete',
    669: 'aio_multi_submit',
    1: 'nosys',
}

for i, name in TARGETS.items():
    fields, call = entry(i)
    line = (f'sys {i:3d} {name:18s} [+0]=0x{fields[0]:08x} [+4]=0x{fields[1]:08x} '
            f'[+8]=0x{fields[2]:08x} [+12]=0x{fields[3]:08x} call=0x{call:x}')
    toff = va2off(call)
    if 0 <= toff < len(ELF) and ELF[toff] == 0xE9:
        rel = int.from_bytes(ELF[toff+1:toff+5], 'little')
        target = call + 5 + rel
        toff2 = va2off(target)
        pro = ELF[toff2:toff2+48].hex()
        line += f'\n        thunk jmp -> 0x{target:x}  prologue: {pro}'
    print(line)
