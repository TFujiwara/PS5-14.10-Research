"""PS5 14.22 kernel sysent extractor — phase 2: full table dump at the
677-entry candidate (file_off 0xd10da8, ESIZE=24, sy_call@+16).
Also dumps the AIO-family entries (662/663/664/666/669/670-1 = nosys
mapping per the bank) and cross-checks against the 14.10 syscall table.
"""
import pathlib, struct

ELF = r'E:\Proyectos\WIP\PS5-1410\kernel_1422\kernel_1422.elf'
data = pathlib.Path(ELF).read_bytes()

TEXT_OFF = 0x10000
TEXT_VA = 0xffffffff80210000
TEXT_LEN = 0xce0000

ESIZE = 24
CALL_OFF = 16
TABLE_OFF = 0xd10da8
NENT = 690

def off_to_va(off): return TEXT_VA + (off - TEXT_OFF)

out = []
out.append('=== PS5 14.22 sysent table (kernel_1422.elf) ===')
out.append(f'table file_off  {TABLE_OFF:#x}, ESIZE={ESIZE}, sy_call@+{CALL_OFF}')
out.append('')

# dedupe the addresses to find nosys/shared stubs
call_addrs = {}
for i in range(NENT):
    off = TABLE_OFF + i * ESIZE
    va = int.from_bytes(data[off + CALL_OFF:off + CALL_OFF + 8], 'little')
    call_addrs[i] = va

# find repeated addresses (shared stubs like nosys)
from collections import Counter
counts = Counter(call_addrs.values())
shared = {va: n for va, n in counts.items() if n > 3}
print('   shared call addrs (>3 entries each):')
for va, n in sorted(shared.items(), key=lambda kv: -kv[1]):
    print(f'     {va:#x} x{n}')
print()

# dump range 0..~680 as text
names_hint = {
    0: 'syscall', 1: 'nosys', 2: 'cexit', 3: 'cfork', 4: 'cwait', 5: 'clink',
    6: 'cunlink', 20: 'getpid', 54: 'ioctl', 65: 'msync', 97: 'socketpair',
    188: 'stat', 189: 'fstat', 202: 'sysctl', 272: 'getdirentries',
    305: 'modnext', 308: 'kldstat', 337: 'kldsym', 416: 'sigaction',
    430: 'thr_create', 442: 'thr_suspend', 454: '_umtx_op', 455: 'thr_new',
    477: 'mmap', 532: 'handle fork', 538: 'evf_create', 540: 'evf_lookup',
    547: 'qmp', 557: 'namedobj_create', 558: 'namedobj_delete',
    593: 'dynlib_get_info', 601: 'proc_control', 608: 'dynlib_get_info_ex',
    615: 'proc_info', 622: 'ipmimgr', 624: 'vm_op_count', 628: 'mmap_dmem',
    637: 'set_phys_fmem_limit', 643: 'chicken_switch', 649: 'evf_family',
    570: 'sysctlbyname', 587: 'cred_meta', 615: 'self_stat',
    662: 'aio_multi_delete', 663: 'aio_write2', 664: 'aio_multi_poll',
    665: 'batch_lethal', 666: 'aio_multi_cancel', 668: 'suspect',
    669: 'aio_multi_submit', 670: 'aio_init', 671: 'rsrc_class',
    676: 'cpu_mode', 677: 'TAIL', 679: 'TAIL', 300: 'skipped',
}
for i in range(NENT):
    va = call_addrs[i]
    # classify
    tag = ''
    if va in shared:
        tag = ' [shared]' if shared[va] > 3 else ''
    line = f'  {i:4d}  call=0x{va:x}{tag}'
    if i in names_hint:
        line += f'  ({names_hint[i]})'
    out.append(line)

# target-focus on the AIO family the lapse exploit needs
print('\n== AIO-family entries (the lapse targets) ==')
aio_idx = {662: 'aio_multi_delete', 663: 'aio_multi_write',
           664: 'aio_multi_poll', 666: 'aio_multi_cancel',
           669: 'aio_multi_submit', 670: 'aio_init',
           661: 'sys661_shared' if 661 in call_addrs else None,
           665: 'batch665', 667: 'batch667', 668: 'batch668'}
for i, nm in aio_idx.items():
    if i in call_addrs:
        print(f'  sys {i:3d} {nm:20s} call=0x{call_addrs[i]:x}')

# the Sony range (600..690)
print('\n== Sony syscall range 590-690 ==')
for i in range(590, min(690, NENT)):
    va = call_addrs[i]
    print(f'  {i:3d}  call=0x{va:x}')

path = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\results\phase24_jail_pfs\kernel_1422_sysent_dump_20261202.txt')
path.write_text('\n'.join(out), encoding='utf-8')
print(f'\nfull table written to {path} ({len(out)} lines)')
