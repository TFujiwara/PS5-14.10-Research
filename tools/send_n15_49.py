"""Send N15 post-checks (kernel/jailbreak state) to 192.168.0.49:9026."""
import socket, pathlib, struct

HOST = '192.168.0.49'
PORT = 9026
PROBE = r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\probes\phase24_jail_pfs\n15_postchecks.lua'
OUT = r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\results\phase24_jail_pfs\n15_postchecks_14_23_20261202.txt'

src = pathlib.Path(PROBE).read_bytes()
print(f'sending N15 post-checks ({len(src)} bytes)')
s = socket.create_connection((HOST, PORT), timeout=15)
s.sendall(struct.pack('<Q', len(src)) + src)
print('sent; reading (60s window)...')

buf = b''
s.settimeout(60)
try:
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
except socket.timeout:
    print('[60s window ended]')
s.close()

txt = buf.decode('utf-8', errors='replace')
pathlib.Path(OUT).write_text(txt, encoding='utf-8')
print(f'received {len(buf)} bytes -> {OUT}')
print('=' * 60)
print(txt[:3000])
