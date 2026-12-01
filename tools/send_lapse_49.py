HOST = '192.168.0.49'
PORT = 9026

def send_lapse(disabler: bool, window_sec: int, out_name: str):
    import pathlib, socket, struct
    src = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\probes\phase24_jail_pfs\lapse.lua').read_bytes()
    flag = b'--disable-signal-handler\n' if disabler else b''
    payload = flag + src

    print(f'sending lapse.lua ({len(src)} bytes) + flag={flag}')
    s = socket.create_connection((HOST, PORT), timeout=15)
    s.sendall(struct.pack('<Q', len(payload)) + payload)
    print(f'sent; reading ({window_sec}s window)...')

    buf = b''
    s.settimeout(window_sec)
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    except socket.timeout:
        print(f'[{window_sec}s window ended]')
    s.close()
    txt = buf.decode('utf-8', errors='replace')
    out = pathlib.Path(out_name)
    out.write_text(txt, encoding='utf-8')
    print(f'received {len(buf)} bytes -> {out}')
    print('=' * 60)
    print(txt[:4000])





"""lapse/N14b runner"""

if __name__ == '__main__':
    send_lapse(True, 240, r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\results\phase24_jail_pfs\lapse_run2_14_23_20261202.txt')
