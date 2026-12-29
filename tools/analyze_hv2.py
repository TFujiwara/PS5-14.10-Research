import struct, re
d = open(r'C:\Users\Cristian\Downloads\hypervisor.elf', 'rb').read()
# This is NOT a standard ELF payload for elfldr — it's a raw HYPERVERISOR binary
# (single LOAD segment, RWE flags 0x7, entry=0). This is the PS5's actual
# hypervisor code, not a userland payload. The PS5 runs a Type-1 hypervisor
# (SceHypervisor) below the kernel. This ELF would be the HV image itself.
# Look for firmware version references and build info:
strings = re.findall(rb'[\x20-\x7e]{8,}', d)
for s in strings:
    t = s.decode()
    if any(kw in t for kw in ['14.', '14.', 'build', 'BUILD', 'rev', 'REV', 'branch', 'BRANCH', 'date', 'DATE', 'commit', 'SDK', 'sdk']):
        print(f'  {t[:140]}')
print()
# Look for HV-specific syscall numbers and magic values
hv_calls = re.findall(rb'VMMCALL_HV_\w+', d)
print(f'VMMCALL refs: {[x.decode() for x in hv_calls]}')
# Search for the HV syscall dispatch table
hv_dispatch = re.findall(rb'HVCALL_\w+', d)
print(f'HVCALL refs: {sorted(set(x.decode() for x in hv_dispatch))}')
# Look for sceSbl* references (the secure bootloader services that the HV wraps)
sbl = re.findall(rb'sceSbl\w+', d)
print(f'SBL refs: {sorted(set(x.decode() for x in sbl))[:15]}')
# Search for cred/caps/things that would indicate privilege escalation
cred = re.findall(rb'cred\w*|caps\w*|priv\w*|root\w*|sandbox', d)
print(f'cred/caps refs: {sorted(set(x.decode() for x in cred))[:15]}')
