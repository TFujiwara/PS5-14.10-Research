import struct, os, sys
path = r'C:\Users\Cristian\Downloads\hypervisor.elf'
size = os.path.getsize(path)
d = open(path, 'rb').read()
print(f'size: {size} bytes')
print(f'magic: {d[:4]}')
cls = d[4]
print(f'class: {"64-bit" if cls==2 else "32-bit"}')
etype = struct.unpack_from("<H", d, 16)[0]
print(f'type: {etype}')
mach = struct.unpack_from("<H", d, 18)[0]
print(f'machine: {"x86_64" if mach==62 else hex(mach)}')
entry = struct.unpack_from("<Q", d, 24)[0]
print(f'entry: 0x{entry:x}')
phoff = struct.unpack_from("<Q", d, 32)[0]
phnum = struct.unpack_from("<H", d, 56)[0]
shnum = struct.unpack_from("<H", d, 60)[0]
print(f'phoff: {phoff} phnum: {phnum} shnum: {shnum}')
print()
# Parse program headers
for i in range(phnum):
    off = phoff + i * 56
    ptype = struct.unpack_from("<I", d, off)[0]
    pflags = struct.unpack_from("<I", d, off+4)[0]
    poff = struct.unpack_from("<Q", d, off+8)[0]
    pva = struct.unpack_from("<Q", d, off+16)[0]
    pfilesz = struct.unpack_from("<Q", d, off+32)[0]
    pmemsz = struct.unpack_from("<Q", d, off+40)[0]
    ptype_name = {1:'LOAD', 2:'DYNAMIC', 3:'INTERP', 4:'NOTE', 6:'PHDR', 7:'TLS', 8:'GNU_RELRO', 0x6474e550:'GNU_EH_FRAME', 0x6474e551:'GNU_STACK', 0x70000001:'SCE_RODATA', 0x70000002:'SCE_TEXT'}.get(ptype, hex(ptype))
    print(f'  PH[{i}] {ptype_name:20s} off=0x{poff:06x} va=0x{pva:08x} filesz=0x{pfilesz:06x} memsz=0x{pmemsz:06x} flags={pflags:#x}')
print()
# strings dump — look for firmware references, function names, version hints
import re
strings = re.findall(rb'[\x20-\x7e]{6,}', d)
interesting = [s.decode() for s in strings if any(kw in s for kw in [b'14.', b'hypervisor', b'HV', b'kernel', b'kstuff', b'elfldr', b'payload', b'14.23', b'14.42', b'14.20', b'offsets', b'GATE', b'firmware', b'cred', b'patch', b'r0run', b'callsock'])]
print(f'=== interesting strings ({len(interesting)}) ===')
for s in interesting[:40]:
    print(f'  {s[:120]}')
