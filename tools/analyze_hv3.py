import struct, re
d = open(r'C:\Users\Cristian\Downloads\hypervisor.elf', 'rb').read()

# This is the PS5's actual SceHypervisor binary (the ring -1 below the kernel)
# NOT a userland payload — it runs BELOW the FreeBSD kernel.
# Key evidence:
#   - Single RWE LOAD segment (the HV runs without normal ELF sections)
#   - entry=0 (raw binary, loaded by the bootloader at HV_BASE)
#   - References to NPTXO (Nested Page Table eXtended Operation = AMD-V RVI)
#   - "Check your DIPSW 124: enable_securevm" — the HV has a secure VM mode
#   - "hypervisor_org.elf" and "hypercore.elf" — the original HV image names
#   - "Userland NPT XO for SDK 14.00" — the NPT (Nested Page Table) controls
#     what userland/kernel can see. This IS the mechanism that enforces W^X
#     and the memory fences we measured on the device.

# CRITICAL ANALYSIS: What would this file do if sent to elfldr?
# NOTHING useful. elfldr loads userland ELFs into the WebProcess/game process.
# This hypervisor.elf is a RING -1 binary that runs BEFORE the kernel.
# It would:
#  1. NOT execute (elfldr loads it into the game process address space, not ring-1)
#  2. If somehow executed: it would immediately crash (it expects to be loaded
#     at a specific physical address by the bootloader, with the CPU in
#     a specific state, with BIOSARGS passed by the boot process)
#  3. It is NOT a kernel exploit or a privilege escalation payload

# What would it be USEFUL for?
# 1. REVERSE ENGINEERING the hypervisor to understand:
#    - How NPT (Nested Page Tables) enforce W^X (the "hypervisor W^X" law)
#    - The HV syscall interface (VMMCALL numbers)
#    - Whether the HV has exploitable bugs (HV bugs = ring -1 to ring 0 = full control)
# 2. Diffing against other firmware versions to find HV changes
# 3. Understanding why our fences exist (thr_new kill, mmap fence, VM-query hardening)

# Where did this come from? It was likely extracted from the 14.42 firmware PUP
# (the file that patched blu-point). Someone dumped the HV binary from the PUP.

# Can we use it to get hypervisor access on 14.23?
# NO — not directly. The HV is loaded by the boot chain BEFORE the kernel.
# To replace the HV you'd need to exploit the bootloader chain (requires a
# hardware/bootloader-level exploit, not a WebKit/network exploit).
# BUT: studying it tells us EXACTLY what the HV enforces, which helps us
# understand WHY our fences exist and WHERE the enforcement gap might be.

# Check for the NPT (Nested Page Table) enforcement details:
npt = re.findall(rb'NPT\w*|npt\w*|NPTXO|load_area\w*|NPF\w*', d)
print(f'NPT refs: {sorted(set(x.decode() for x in npt))[:20]}')

# Look for the HV syscall dispatch (how the kernel communicates with the HV)
hv_syscall = re.findall(rb'HV[A-Z_]+\d*|VMMCALL\w*', d)
print(f'HV syscall refs: {sorted(set(x.decode() for x in hv_syscall))[:20]}')

# Search for access control / permission enforcement
perms = re.findall(rb'XO\b|NX\b|W\^X|protect\w*|permission\w*|RWX|RO\b', d)
print(f'permission refs: {sorted(set(x.decode() for x in perms))[:20]}')

# Look for the secure VM / debug VM references
sv = re.findall(rb'secure\w*|debug_vm|enable_securevm|Nyx|DIPSW', d)
print(f'secure VM refs: {sorted(set(x.decode() for x in sv))}')
