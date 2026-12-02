"""kernel_1422 dive #4: _aio_multi_delete body decode — is the no-wlock
race path already closed at 14.22?

The delete handler: thunk 0x8046daa8 -> small wrapper (loads [rdi],
[rdi+8], [rdi+0x10] into rsi/edx/rcx then jmp +9) -> real body.
Dump the real body 0x300 bytes and decode: calls to lock primitives,
the ao_rem_ids branch, free_queue_entry placement.

The 14.10 bug shape (from lapse comments):
    u_int rem_ids = obj->ao_rem_ids;
    if (rem_ids != 1) {          // <-- no wlock on this path
        obj->ao_rem_ids = --rem_ids;
        free_queue_entry(...); obj->ao_entries[i] = NULL;
    } else { ... }
If the 14.22 body shows the same unlocked decrement branch, the race
died with 14.23; if the decrement is already locked at 14.22, lapse's
race died earlier (or only ever engaged <=10.01 as its README says).
"""
import pathlib

ELF = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\kernel_1422\kernel_1422.elf').read_bytes()
TEXT_VA = 0xffffffff80210000
TEXT_OFF = 0x10000

def va2off(va):
    return TEXT_OFF + (va - TEXT_VA)

# wrapper at 0x805b8680: 55 4889e5 488b06 488b5608 488b4e10 4889c6 5d e9 09000000
off = va2off(0xffffffff805b8680)
print('wrapper @0x805b8680:', ELF[off:off+32].hex())
rel = int.from_bytes(ELF[off+0x11:off+0x15], 'little')
BODY = 0xffffffff805b8680 + 0x15 + rel
print(f'real body starts 0x{BODY:x}')
boff = va2off(BODY)

# map calls in first 0x300 bytes
print()
print('calls (e8 rel32) in body 0x300:')
calls = []
for k in range(0x300):
    if ELF[boff+k] == 0xE8:
        r = int.from_bytes(ELF[boff+k+1:boff+k+5], 'little')
        t = BODY + k + 5 + r
        if TEXT_VA <= t < 0xffffffff80ef0000:
            calls.append((BODY + k, t))
            print(f'  +0x{k:03x}: call 0x{t:x}')

# compare against known AIO shared helpers from dive1
KNOWN = {0xffffffff80e34bd0: 'ptr-validator(TLS+page-mask)',
         0xffffffff80d2f940: 'fastcmp/idx',
         0xffffffff80e1d4e0: 'helper x4',
         0xffffffff80c08390: 'helper (rdi-ld+0x578 jz ret)',
         0xffffffff80c083d0: 'helper (mov 2; jz; ld+0x578)',
         0xffffffff805bc200: 'AIO-near helper',
         0xffffffff80e46cc0: 'helper (cmp +0x138; jne)',
         0xffffffff80e34e80: 'helper x2',
         0xffffffff80e1d400: 'helper x2'}
print()
for at, t in calls:
    if t in KNOWN:
        print(f'  known: +0x{at-BODY:03x} -> {KNOWN[t]} (0x{t:x})')

print()
print('body hex 0x300:')
for k in range(0, 0x300, 16):
    print(f'  +0x{k:02x}: {ELF[boff+k:boff+k+16].hex()}')
