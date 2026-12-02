"""kernel 14.22 dive #5: aio_multi_submit (sys 669) real-body disassembly.

Chain: sysent 669 -> thunk 0xffffffff8046dad0 -> wrapper 0xffffffff805bae10
(wrapper shape: load 5 args from uap: [rdi]=cmd [rdi+8]=reqs [rdi+0x10]=
num_reqs [rdi+0x18]=prio/class [rdi+0x20]=ids, then jmp +3).

Hunt targets for an exploitable bug reachable from the game jail:
- copyin of reqs[] without per-entry validation
- the ids[] copyout: is count clamped anywhere? (14.10 bank measured
  'destination range-checked, count NOT clamped' on 669's sibling path)
- the task/class arg: if class indexes a kernel array OOB
- write of kernel pointers into any userland-mediated field
"""
import pathlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ELF = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\kernel_1422\kernel_1422.elf').read_bytes()
TEXT_VA = 0xffffffff80210000
TEXT_OFF = 0x10000
TEXT_END = 0xffffffff80ef0000

def va2off(va):
    return TEXT_OFF + (va - TEXT_VA)

# wrapper
WOFF = va2off(0xffffffff805bae10)
wrapper = ELF[WOFF:WOFF+0x20]
# find the jmp rel32 after 'ret'
jmp_off = wrapper.find(b'\xe9', 1)
wrapper_body = 0xffffffff805bae10 + jmp_off + 5 + int.from_bytes(wrapper[jmp_off+1:jmp_off+5], 'little')
print(f'wrapper 0xffffffff805bae10: {wrapper.hex()}')
print(f'real body: 0x{wrapper_body:x}')

BODY = wrapper_body
SPAN = 0x900
boff = va2off(BODY)
md = Cs(CS_ARCH_X86, CS_MODE_64)
out = []
for insn in md.disasm(ELF[boff:boff+SPAN], BODY):
    line = f'0x{insn.address:x}: {insn.mnemonic} {insn.op_str}'
    if insn.mnemonic.startswith(('call', 'j')):
        try:
            t = int(insn.op_str, 16)
            if TEXT_VA <= t < TEXT_END:
                line += f'   ; -> 0x{t:x}'
        except ValueError:
            pass
    out.append(line)
print(f'{len(out)} instructions')
path = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\results\phase24_jail_pfs\aio_multi_submit_disasm_14_22_20261202.txt')
path.write_text('\n'.join(out), encoding='utf-8')
print('banked ->', path)

# flag interesting ops inline
print('--- interesting ops (lock/0xcc/memset/cb/new/count cmp big) ---')
for ln in out:
    low = ln.lower()
    if any(k in low for k in ('lock', '0xcc', 'notrack', 'cb ', 'sub    rsp, 0x', 'cmp    eax, 0x8000', 'lea    rbx, [rip')):
        print(ln)
