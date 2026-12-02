"""kernel 14.22 dive #8: aio_multi_cancel (666) real body 0x805ba440..end
+ decode. Post-thunk shape seen in dive7:
  wrapper 0x805ba420 (3-arg unfold) -> body 0x805ba440.
Also: evf family bodies queued next (evf_set/evf_clear/evf_wait full
bodies for the ENLARGE-dependent leak chain).
Span bounded by adjacent entry (0x805ba420 + 0x200 = to file end of
this handler family; use 0x500 max or until ret+ud2 pattern.
"""
import pathlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ELF = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\kernel_1422\kernel_1422.elf').read_bytes()
TEXT_VA = 0xffffffff80210000
TEXT_OFF = 0x10000
TEXT_END = 0xffffffff80ef0000

def va2off(va):
    return TEXT_OFF + (va - TEXT_VA)

md = Cs(CS_ARCH_X86, CS_MODE_64)

# disasm the cancel body
BODY = 0xffffffff805ba440
SPAN = 0x500
off = va2off(BODY)
out = []
for insn in md.disasm(ELF[off:off+SPAN], BODY):
    ln = f'0x{insn.address:x}: {insn.mnemonic} {insn.op_str}'
    if insn.mnemonic.startswith(('call', 'j')):
        try:
            t = int(insn.op_str, 16)
            if TEXT_VA <= t < TEXT_END:
                ln += f'   ; -> 0x{t:x}'
        except ValueError:
            pass
    out.append(ln)
path = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\results\phase24_jail_pfs\aio_cancel_disasm_14_22_20261202.txt')
path.write_text('\n'.join(out), encoding='utf-8')
print(f'cancel: {len(out)} insns -> {path}')
# quick flag of interesting ops
print('--- interesting ops in cancel ---')
for ln in out:
    low = ln.lower()
    if any(k in low for k in ('lock', 'copyout', 'copyin', 'malloc', 'free', 'xadd', 'xchg', 'ret')):
        print(ln)
