"""Send lapse.lua (kernel-exploit attempt) to 192.168.0.49:9026.

Kill-safe per the loader design (its own signal-handler option gathers
output); the outcome set is: kernel_rw (JACKPOT), clean reject, or process
kill (relaunchable — the save vehicle restarts the loader in one tile tap).
"""
import socket, pathlib, struct

HOST = '192.168.0.49'
PORT = 9026
src = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\probes\phase24_jail_pfs\lapse.lua').read_bytes()

print(f'sending lapse.lua ({len(src)} bytes)')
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
    print('[timeout window ended]')
s.close()

txt = buf.decode('utf-8', errors='replace')
out = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\results\phase24_jail_pfs\lapse_run_14_23_20261202.txt')
out.write_text(txt, encoding='utf-8')
print(f'received {len(buf)} bytes -> {out}')
print('=' * 60)
print(txt[:4000])
