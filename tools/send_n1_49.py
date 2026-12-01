"""Send N1 (pfsmnt/sandbox enumeration) to the Lua loader on 192.168.0.49:9026.

Protocol (loader): 8-byte LE length prefix + raw Lua source.
"""
import socket, pathlib, struct, sys

HOST = '192.168.0.49'
PORT = 9026
PROBE = r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\probes\phase24_jail_pfs\n1_pfsmnt_enum.lua'

src = pathlib.Path(PROBE).read_bytes()
print(f'sending N1 ({len(src)} bytes) to {HOST}:{PORT}')

s = socket.create_connection((HOST, PORT), timeout=15)
s.sendall(struct.pack('<Q', len(src)) + src)
print('sent; reading...')

# collect until timeout or clean close
buf = b''
s.settimeout(30)
try:
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
except socket.timeout:
    print('[recv timeout - treating as end of output]')
s.close()

txt = buf.decode('utf-8', errors='replace')
out = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\results\phase24_jail_pfs\n1_pfsmnt_enum_14_23_20261201.txt')
out.write_text(txt, encoding='utf-8')
print(f'received {len(buf)} bytes -> {out}')
print('=' * 60)
print(txt[:3000])
