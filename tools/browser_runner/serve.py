#!/usr/bin/env python3
"""Minimal HTTPS+DNS server for PS5 browser probes.

Serves HTML/JS from tools/browser_runner/ and probes/phase13_webkit/,
answers DNS queries for the User's Guide domains (A record -> this host),
and logs beacon GET requests to stdout and a timestamped file.

Usage:
    python3 tools/browser_runner/serve.py [--port 443] [--no-dns] [--no-tls]
        [--cert cert.pem --key key.pem] [--upstream 1.1.1.1]

DNS: hijacks ps5.np.playstation.net and manuals.playstation.net to this
host; every other name is forwarded to --upstream so the guide's envelope
fetches still resolve. Disable with --no-dns.

TLS: uses --cert/--key if given; otherwise reuses server.crt/server.key or
generates a self-signed cert for ps5.np.playstation.net + manuals.playstation.net
(openssl if present, else pure-Python via the cryptography package).
"""

import argparse
import datetime
import http.server
import os
import pathlib
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
from urllib.parse import urlsplit, parse_qs

ROOT = pathlib.Path(__file__).resolve().parent
PROJECT = ROOT.parent.parent

STATIC = {
    '/': ROOT / 'p550.html',
    '/p550.html': ROOT / 'p550.html',
    '/p550.js': PROJECT / 'probes' / 'phase13_webkit' / 'p550-canvas-uaf-transform-leak.js',
    '/fuzz.html': ROOT / 'fuzz.html',
    # wrapper pages fetch short script names; map them to the probe sources
    '/p551.js': PROJECT / 'probes' / 'phase13_webkit' / 'p551-canvas-uaf-variants.js',
    '/p552.js': PROJECT / 'probes' / 'phase13_webkit' / 'p552-canvas-uaf-desync-exploit.js',
    '/p553.js': PROJECT / 'probes' / 'phase13_webkit' / 'p553-canvas-uaf-write-confirm.js',
    '/p554d.js': PROJECT / 'probes' / 'phase13_webkit' / 'p554d-sametype-deep.js',
    '/p555.js': PROJECT / 'probes' / 'phase13_webkit' / 'p555-reentrancy-timing.js',
    '/p556.js': PROJECT / 'probes' / 'phase13_webkit' / 'p556-rab-offset-race.js',
    '/p561.js': PROJECT / 'probes' / 'phase13_webkit' / 'p561-transfer-sort-uaf.js',
}

MIME = {'.html': 'text/html', '.js': 'application/javascript', '.css': 'text/css', '.json': 'application/json', '.png': 'image/png',
        '.svg': 'image/svg+xml', '.gif': 'image/gif', '.bmp': 'image/bmp', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
        '.webp': 'image/webp', '.ico': 'image/x-icon', '.tif': 'image/tiff', '.tiff': 'image/tiff',
        '.ttf': 'font/ttf', '.otf': 'font/otf', '.woff': 'font/woff', '.woff2': 'font/woff2'}

LOG_DIR = ROOT / 'beacon_logs'

# Domains the 14.10 User's Guide actually queries (docs/BROWSER_ENTRY_INFRA_2026-10-19.md).
# envelope*.np.dl.playstation.net must keep resolving, so it is forwarded, not hijacked.
DNS_HIJACK = {'ps5.np.playstation.net', 'manuals.playstation.net'}
# Blackholed: game-patch delivery + firmware update hosts. The Racer Revenge
# (CUSA03474/CUSA03492) patch fixes the ps2emu escape — the console must never
# resolve a working path to it while Luac0re testing runs. Blocking the FW
# update host also protects the research floor from a silent 14.23.
DNS_BLACKHOLE = {
    'gs2.ww.np.dl.playstation.net',   # game patch/pkg delivery
    'fuk01.ps5.update.playstation.net',  # firmware update
}
DNS_TTL = 60


def generate_self_signed(certfile, keyfile):
    if shutil.which('openssl') is not None:
        print('Generating self-signed cert for ps5.np.playstation.net ...')
        subprocess.run([
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', str(keyfile), '-out', str(certfile),
            '-days', '365', '-subj', '/CN=ps5.np.playstation.net',
            '-addext', 'subjectAltName=DNS:ps5.np.playstation.net,DNS:manuals.playstation.net,DNS:*.np.playstation.net',
        ], check=True)
    else:
        generate_self_signed_crypto(certfile, keyfile)
    print(f'Cert: {certfile}\nKey:  {keyfile}')


def generate_self_signed_crypto(certfile, keyfile):
    """Self-signed cert without openssl, via the cryptography package."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'ps5.np.playstation.net')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName('ps5.np.playstation.net'),
            x509.DNSName('manuals.playstation.net'),
            x509.DNSName('*.np.playstation.net'),
        ]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pathlib.Path(certfile).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    pathlib.Path(keyfile).write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))


def parse_dns_query(data):
    """Parse the first question of a UDP DNS query.

    Returns (qid, question_bytes, name) with question_bytes the raw
    question section to echo back, or None if the packet is malformed.
    """
    if len(data) < 12:
        return None
    qid, _flags, qdcount, _, _, _ = struct.unpack('>HHHHHH', data[:12])
    if qdcount < 1:
        return None
    offset = 12
    labels = []
    while offset < len(data):
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0:  # compression pointer: unsupported in queries
            return None
        offset += 1
        if offset + length > len(data):
            return None
        labels.append(data[offset:offset + length].decode('ascii', 'replace'))
        offset += length
    else:
        return None
    if offset + 4 > len(data):
        return None
    return qid, data[12:offset + 4], '.'.join(labels).lower()


def build_dns_response(qid, question_bytes, ip=None):
    """Build a DNS response. With ip -> one A record; without -> NXDOMAIN."""
    if ip is None:
        flags = 0x8183  # QR + RD + RA + NXDOMAIN
        answer = b''
    else:
        flags = 0x8180  # QR + RD + RA
        answer = (
            b'\xc0\x0c'
            + struct.pack('>HHIH', 1, 1, DNS_TTL, 4)
            + socket.inet_aton(ip)
        )
    header = struct.pack('>HHHHHH', qid, flags, 1, 1 if ip else 0, 0, 0)
    return header + question_bytes + answer


class DNSHandler(socketserver.BaseRequestHandler):
    _seen_forwarded = set()

    def handle(self):
        data, sock = self.request
        parsed = parse_dns_query(data)
        if parsed is None:
            return
        qid, question_bytes, name = parsed
        server = self.server
        if server.blackhole and name in DNS_BLACKHOLE:
            if name not in DNSHandler._seen_forwarded:
                DNSHandler._seen_forwarded.add(name)
                print(f'[DNS] (blackholed) {name} -> 0.0.0.0 (update/patch blocked)')
            sock.sendto(build_dns_response(qid, question_bytes, '0.0.0.0'), self.client_address)
            return
        if name in DNS_HIJACK:
            print(f'[DNS] {name} -> {server.host_ip} (hijacked)')
            sock.sendto(build_dns_response(qid, question_bytes, server.host_ip), self.client_address)
            return
        if name not in DNSHandler._seen_forwarded:
            DNSHandler._seen_forwarded.add(name)
            print(f'[DNS] (forwarded) {name} -> {server.upstream}')
        try:
            upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            upstream.settimeout(3)
            upstream.sendto(data, (server.upstream, 53))
            reply, _ = upstream.recvfrom(4096)
            sock.sendto(reply, self.client_address)
        except OSError:
            sock.sendto(build_dns_response(qid, question_bytes), self.client_address)


class DNSServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True

    def __init__(self, address, host_ip, upstream, blackhole=False):
        self.host_ip = host_ip
        self.upstream = upstream
        self.blackhole = blackhole
        super().__init__(address, DNSHandler)


# v940 response-fuzz corpus: one malformed HTTP response per case, written
# raw into the TLS stream. Well-formed-ish cases carry Connection: close;
# the handler return closes the socket for every case (HTTP/1.0 semantics).
RAW_RESPONSES = {}
_body = b'v940-body-0123456789' * 8
RAW_RESPONSES['r00_control'] = (b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n'
    b'Content-Length: ' + str(len(_body)).encode() + b'\r\nConnection: close\r\n\r\n' + _body)
RAW_RESPONSES['r01_bad_version'] = b'FUZZ/9.9 200 OK\r\nContent-Length: 4\r\n\r\nABCD'
RAW_RESPONSES['r02_header_flood'] = (b'HTTP/1.1 200 OK\r\n' +
    b''.join(b'X-F%d: v\r\n' % i for i in range(500)) + b'Connection: close\r\n\r\n' + _body)
RAW_RESPONSES['r03_header_smuggle'] = (b'HTTP/1.1 200 OK\r\nX-A: one\r\nX-B: two\r\n'
    b'Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n')
RAW_RESPONSES['r04_cl_lie_big'] = (b'HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n'
    b'Connection: close\r\n\r\n' + _body)
RAW_RESPONSES['r05_cl_overflow'] = (b'HTTP/1.1 200 OK\r\nContent-Length: 4294967296\r\n'
    b'Connection: close\r\n\r\n' + _body)
RAW_RESPONSES['r06_cl_duplicate'] = (b'HTTP/1.1 200 OK\r\nContent-Length: 100\r\n'
    b'Content-Length: 5\r\nConnection: close\r\n\r\n' + _body)
RAW_RESPONSES['r07_chunked_malformed'] = (b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n'
    b'Connection: close\r\n\r\n-1\r\n' + _body)
RAW_RESPONSES['r08_chunked_size_overflow'] = (b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n'
    b'Connection: close\r\n\r\nFFFFFFFFFFFFFFFF\r\n' + _body)
RAW_RESPONSES['r09_no_headers'] = b'HTTP/1.1 200 OK\r\n\r\n' + _body
RAW_RESPONSES['r10_huge_reason'] = (b'HTTP/1.1 200 ' + b'A' * 65536 + b'\r\n'
    b'Content-Length: 4\r\n\r\nABCD')
RAW_RESPONSES['r11_cl_lie_small'] = (b'HTTP/1.1 200 OK\r\nContent-Length: 10\r\n'
    b'Connection: close\r\n\r\n' + _body)
RAW_RESPONSES['r12_nul_header'] = (b'HTTP/1.1 200 OK\r\nX-Nul: a\x00b\r\n'
    b'Content-Length: 4\r\n\r\nABCD')
RAW_RESPONSES['r13_obs_fold'] = (b'HTTP/1.1 200 OK\r\nX-Fold: first\r\n\tsecond\r\n'
    b'Content-Length: 4\r\n\r\nABCD')
RAW_RESPONSES['r14_status_nonnum'] = b'HTTP/1.1 abc def\r\nContent-Length: 4\r\n\r\nABCD'
RAW_RESPONSES['r15_huge_header'] = (b'HTTP/1.1 200 OK\r\nX-Big: ' + b'B' * 65536 +
    b'\r\nContent-Length: 4\r\n\r\nABCD')


class ProbeHandler(http.server.BaseHTTPRequestHandler):
    server_version = 'PS5Probe/1.0'
    log_file = None
    log_lock = threading.Lock()

    def log_message(self, fmt, *args):
        ts = datetime.datetime.now().strftime('%H:%M:%S')
        print(f'[{ts}] {self.client_address[0]} {fmt % args}')

    def do_GET(self):
        parsed = urlsplit(self.path)
        path = parsed.path

        if path.startswith('/document/') and '/ps5/' in path:
            # 2026-12-12an: upstream-stack bridge — V14-research document tree first,
            # then fall back to the legacy probe rewrite (N25 law).
            suffix0 = path.split('/ps5/', 1)[1]
            cand = (ROOT / '..' / '..' / '..' / 'V14-research' / 'exploit' / 'host' / 'document' / 'en' / 'ps5').resolve() / suffix0
            try:
                if cand.is_file():
                    body = cand.read_bytes()
                    ctype = 'application/javascript; charset=utf-8' if suffix0.endswith('.js') else 'text/html; charset=utf-8'
                    self.send_response(200)
                    self.send_header('Content-Type', ctype)
                    self.send_header('Content-Length', str(len(body)))
                    self.send_header('Cache-Control', 'no-store')
                    self.end_headers()
                    self.wfile.write(body)
                    return
            except OSError:
                pass
            suffix = path.split('/ps5/', 1)[1]
            path = '/' + suffix

                # 2026-12-03i: p819 hub — cross-forward OOB (taller alias canvas)
        # 2026-12-03j: p820 hub - OOB bounds mapping
        # 2026-12-03k: p821 hub - backing map + far OOB
        # 2026-12-03l: p821b hub - far-read via second tall canvas
        # 2026-12-03m: p822 hub - alias-resize far-read
        # 2026-12-03n: p823 hub - heap farm far-read
        # 2026-12-03r: p840 hub - live state-stack walk
        # 2026-12-03s: p841 hub - state stack forge
        # 2026-12-03t: p850 hub - DataListButton UAF (CVE-2026-64783 probe)
        # 2026-12-03u: p851 hub - metadata overflow retest (14.23)
        # 2026-12-03v: p852 hub - OOB detect
        # 2026-12-03w: p853 hub - controls
        # 2026-12-03x: p854 hub - entry-894 OOB census
        # 2026-12-03y: p855 hub - fresh WebKit fork bug hunt
        # 2026-12-03z: p856 hub - bitmap split discriminator
        # 2026-12-03A: p857 hub - snapshot forge sweep
        # 2026-12-03B: p858 hub - last two surfaces
        # 2026-12-03C: p859 hub - P0+P4 line (768B layout + self-address)
        # 2026-12-03D: p860 hub - P1+P3 APNG shapes census
        # 2026-12-03E: p861 hub - OffscreenCanvas worker line
        # 2026-12-03F: p862 hub - non-audit WebKit surfaces
        # 2026-12-03G: p863 hub - TransformStream race (fresh-fork)
        # 2026-12-03H: p864 hub - WebKit IPC census
        # 2026-12-03I: p865 hub - S3/S8 IPC round-trip
        # 2026-12-03J: p866 hub - media/audio/crypto/WebSocket leftovers
        # 2026-12-03K: p867 hub - RNG big-scale consistency
        # 2026-12-03L: p868 hub - RNG quota + seed
        # 2026-12-04A: p870 hub - day 4 WebIDL/history census
        # 2026-12-04B: p871 hub - CSS-OM window
        # 2026-12-04C: p872 hub - last pure-DOM territories
        # 2026-12-04D: p873 hub - navigator API + postMessage IPC
        # 2026-12-04E: p874 hub - event-face + DOM attributes
        # 2026-12-04F: p875 hub - window internals
        # 2026-12-04G: p876 hub - storage quota / postMessage IPC
        # 2026-12-04H: p877 hub - Mutation/Intl/crypto/locks
        # 2026-12-04M: p880 hub - cross-primitive hunt
        # 2026-12-04N: p881 hub - Canvas2D forged internals
        # 2026-12-04N: p881 hub - Canvas2D forged internals
        # 2026-12-04O: p882 hub - WebGL presence + toDataURL scan
        # 2026-12-04P: p884 hub - Error().stack deep-ret from Canvas
        # 2026-12-04Q: p885 hub - Canvas beginLayer UAF at MaxSaveCount (W38)
        # 2026-12-04S: p886 hub - BroadcastChannel/WebCodecs IPC race (CVE-2026-113897)
        # 2026-12-04T: p887 hub - measureText FontProxy UAF (CVE-2026-112637)
        # 2026-12-04U: p888 hub - staged measureText UAF (hardened beacons)
        # 2026-12-04V: p888b hub - async-font measureText UAF discriminator
        # 2026-12-04W: p889 hub - WebRTC census + binding-lifetime stress
        # 2026-12-04X: p890 hub - final enumeration census (MSE/clipboard/input/speech)
        # 2026-12-04Y: p891 hub - split-fixture rescue (typeof-per-group)
        # 2026-12-04Z: p892 hub - MSE/SourceBuffer binding-lifetime stress
        # 2026-12-04aa: p917 hub - CVE-2026-112697 CSSStyleSheet fan-out UAF
        # 2026-12-04ab: p918 hub - CVE-2026-112640 FontCascadeFonts non-worker trigger
        # 2026-12-04ac: p919 hub - Kernelkatio 46341 canvas overflow (hardened)
        # 2026-12-07ad: p921 hub - Kernelkatio v22.15c StarterKit payload
        if path in ('/', '/index.html'):
            body = (b"<!DOCTYPE html><html><body style=color:#0f0 font-family:monospace>"
                    b"<h2>p921 - Kernelkatio v22.15c payload runner plan</h2>"
                    b"<ul>"
                    b"<li><a href=/elnino/index.html>ElNino 14.23 JB (local mirror - full chain + elfldr, no external DNS)</a></li>"
                    b"<li><a href=/p930_fontseg_replica.html>p930 FontSeg ARW replica (upstream PR #404 - the era-appropriate stage-2)</a></li>"
                    b"<li><a href=/p927d_43720_rung2_real.html>p927d rung-2 (CLOSED: coupling map complete - see P927D-CLOSE)</a></li>"
                    b"<li><a href=/p927c_43720_handoff_bridge.html>p927c 43720-arm handoff bridge (rung-1 PASSED 3/3)</a></li>"
                    b"<li><a href=/p926b_forged_null_walk_v2.html>p926b forged walk V2 (CLOSED: 0/64 rung-1 negative)</a></li>"
                    b"<li><a href=/p926_forged_null_walk.html>p926 forged-null walk v1 (missing load driver - superseded)</a></li>"
                    b"<li><a href=/p923_fingerprint_1423.html>p923 WebKit 14.23 build fingerprint + reuse-decision census (Phase A)</a></li>"
                    b"<li><a href=/p924_walk_1423.html>p924 walk-forge 14.23 (addrof/VP leak walk - p691 fixture unchanged)</a></li>"
                    b"<li><a href=/p1048_b5_smil_65341.html>B5 CVE-2026-65341 SVG SMIL repeatCount overflow (last open lane)</a></li>"
                    b"<li><a href=/p1041_b1_biguint64_43720.html>B1 BigUint64Array 43720 read-companion + DAZ band (CLOSED: branch Z)</a></li>"
                    b"<li><a href=/p920b_event_channel_control.html>p920b event-channel control (VALID font - CLOSED: channel dead)</a></li>"
                    b"<li><a href=/p920_c313577_iterateclients.html>p920 CVE-2026-313577 - CLOSED NEGATIVE on device (reentries=0)</a></li>"
                    b"<li><a href=/p921_kernelkatio_starterkit.html>Kernelkatio v22.15c payload (size-ladder, CLOSED NEGATIVE 07 Dec)</a></li>"
                    b"<li><a href=/p553_cve_2026_43720_public_poc_share.html>p553 43720 full public PoC reference</a></li>"
                    b"<li><a href=/p884_error_stack.html>p884 Error().stack deep-ret control</a></li>"
                    b"</ul>"
                    b"<p>ps5 side note: each size-class case is wrapped in the bench beacon law;</p>"
                    b"<p>Kernelkatio payload auto-paginates to next ?idx=N via window.location.replace.</p>"
                    b"</body></html>")
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return
        if path == '/p921_kernelkatio_starterkit.html':
            body = (ROOT / 'p921_kernelkatio_starterkit.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        # 2026-12-07ae: p920 route - CVE-2026-313577 iterateClients re-entrant driver
        if path == '/p920_c313577_iterateclients.html':
            body = (ROOT / 'p920_c313577_iterateclients.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        # 2026-12-07af: p920b route - FontFaceSet event-channel control (valid TTF)
        if path == '/p920b_event_channel_control.html':
            body = (ROOT / 'p920b_event_channel_control.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        # 2026-12-07ag: B1 route - BigUint64Array 43720 read-companion + DAZ band
        if path == '/p1041_b1_biguint64_43720.html':
            body = (ROOT / 'p1041_b1_biguint64_43720.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        # 2026-12-12ap: p930 route - FontSeg ARW replica (upstream PR #404 kit via our beacon law)
        if path == '/p930_fontseg_replica.html':
            body = (ROOT / 'p930_fontseg_replica.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return
        if path == '/p930_prelude.js':
            body = (ROOT / 'p930_prelude.js').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'application/javascript; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return
        if path == '/fontseg_06.js':
            body = (ROOT / 'fontseg_06.js').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'application/javascript; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        # 2026-12-12ao: p927d route - 43720-arm rung-2 (real boot_native_stage attempt)
        if path == '/p927d_43720_rung2_real.html':
            body = (ROOT / 'p927d_43720_rung2_real.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        # 2026-12-12am: p927c route - 43720-arm handoff bridge (option-B rung 1)
        if path == '/p927c_43720_handoff_bridge.html':
            body = (ROOT / 'p927c_43720_handoff_bridge.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        # 2026-12-12al: p926b route - load-driven reclaim window (rung 1 corrected)
        if path == '/p926b_forged_null_walk_v2.html':
            body = (ROOT / 'p926b_forged_null_walk_v2.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        # 2026-12-12ak: p926 route - forged-null walk survival (zero-wash stage-2 rung 1)
        if path == '/p926_forged_null_walk.html':
            body = (ROOT / 'p926_forged_null_walk.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        # 2026-12-11aj: p923 route - WebKit 14.23 fingerprint + reuse-decision census
        if path == '/p923_fingerprint_1423.html':
            body = (ROOT / 'p923_fingerprint_1423.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        # 2026-12-11ai: p924 route - p691 walk-forge-fixed served from probes/ (14.23 addrof-walk device run)
        if path == '/p924_walk_1423.html':
            body = (ROOT.parent.parent / 'probes' / 'phase13_webkit' / 'p691-walk-forge-fixed.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        # 2026-12-07ah: B5 route - CVE-2026-65341 SVG SMIL repeatCount overflow
        if path == '/p1048_b5_smil_65341.html':
            body = (ROOT / 'p1048_b5_smil_65341.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p920_valid.ttf':
            # Primary: local p920_valid.ttf (Windows system-font copy, NOT committed,
            # font licensing). Fallback: our committed f00_valid.ttf fuzzcase font so
            # the control stays reproducible for anyone who clones the repo.
            src = (ROOT / 'p920_valid.ttf')
            if not src.exists():
                src = ROOT / 'fuzzcases' / 'fonts' / 'f00_valid.ttf'
            body = src.read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'font/ttf')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p919_kernelkatio_canvas.html':
            body = (ROOT / 'p919_kernelkatio_canvas.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p918_112640_fonts.html':
            body = (ROOT / 'p918_112640_fonts.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p917_112697_fanout.html':
            body = (ROOT / 'p917_112697_fanout.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p892_mse_stress.html':
            body = (ROOT / 'p892_mse_stress.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p891_split_rescue.html':
            body = (ROOT / 'p891_split_rescue.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p890_final_census.html':
            body = (ROOT / 'p890_final_census.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p889_webrtc_census.html':
            body = (ROOT / 'p889_webrtc_census.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p888b_asyncfont.html':
            body = (ROOT / 'p888b_asyncfont.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p888_staged.html':
            body = (ROOT / 'p888_staged.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p887_measuretext_uaf.html':
            body = (ROOT / 'p887_measuretext_uaf.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p886_bcrace_webcodecs.html':
            body = (ROOT / 'p886_bcrace_webcodecs.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return
        if path == '/p886_worker.js':
            body = (ROOT / 'p886_worker.js').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/javascript; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p885_beginlayer_uaf.html':
            body = (ROOT / 'p885_beginlayer_uaf.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p884_error_stack.html':
            body = (ROOT / 'p884_error_stack.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p882_webgl_todataurl.html':
            body = (ROOT / 'p882_webgl_todataurl.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p881_canvas_forge.html':
            body = (ROOT / 'p881_canvas_forge.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p881_canvas_forge.lua':
            body = (ROOT / 'p881_canvas_forge.lua').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p880_cross_primitive.html':
            body = (ROOT / 'p880_cross_primitive.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p877_intl_crypto.html':
            body = (ROOT / 'p877_intl_crypto.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p876_quota_pm.html':
            body = (ROOT / 'p876_quota_pm.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p875_window_internals.html':
            body = (ROOT / 'p875_window_internals.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p874_event_face.html':
            body = (ROOT / 'p874_event_face.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p873_nav_postmessage.html':
            body = (ROOT / 'p873_nav_postmessage.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p872_last_dom.html':
            body = (ROOT / 'p872_last_dom.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p871_cssom.html':
            body = (ROOT / 'p871_cssom.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p870_day4_webidl.html':
            body = (ROOT / 'p870_day4_webidl.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p868_rng_quota.html':
            body = (ROOT / 'p868_rng_quota.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p867_rng_big.html':
            body = (ROOT / 'p867_rng_big.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p866_media_leftovers.html':
            body = (ROOT / 'p866_media_leftovers.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p865_s3s8_roundtrip.html':
            body = (ROOT / 'p865_s3s8_roundtrip.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p864_ipc_line.html':
            body = (ROOT / 'p864_ipc_line.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p863_ts_race.html':
            body = (ROOT / 'p863_ts_race.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p862_non_audit.html':
            body = (ROOT / 'p862_non_audit.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p861_offscreen_canvas.html':
            body = (ROOT / 'p861_offscreen_canvas.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p860_apng_shapes.html':
            body = (ROOT / 'p860_apng_shapes.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p859_p0p4_line.html':
            body = (ROOT / 'p859_p0p4_line.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p858_last_two.html':
            body = (ROOT / 'p858_last_two.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p857_snapshot_forge.html':
            body = (ROOT / 'p857_snapshot_forge.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p856_bitmap_split.html':
            body = (ROOT / 'p856_bitmap_split.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p855_fresh_fork.html':
            body = (ROOT / 'p855_fresh_fork.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p854_oob_census.html':
            body = (ROOT / 'p854_oob_census.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p853_controls.html':
            body = (ROOT / 'p853_controls.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p852_oob_detect.html':
            body = (ROOT / 'p852_oob_detect.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p851_metadata_overflow.html':
            body = (ROOT / 'p851_metadata_overflow.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p850_datalist_uaf.html':
            body = (ROOT / 'p850_datalist_uaf.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p841_state_stack_forge.html':
            body = (ROOT / 'p841_state_stack_forge.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p840_live_state_walk.html':
            body = (ROOT / 'p840_live_state_walk.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p823_heap_farm.html':
            body = (ROOT / 'p823_heap_farm.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p822_resize_far_read.html':
            body = (ROOT / 'p822_resize_far_read.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p821b_far_read.html':
            body = (ROOT / 'p821b_far_read.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p821_backing_map.html':
            body = (ROOT / 'p821_backing_map.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p820_bounds.html':
            body = (ROOT / 'p820_bounds.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/p819_cross_oob.html':
            body = (ROOT / 'p819_cross_oob.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return
        if path == '/p818_oob_pixel.html':
            body = (ROOT / 'p818_oob_pixel.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return
        if path == '/p817_pixel_buffer.html':
            body = (ROOT / 'p817_pixel_buffer.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return
        if path == '/p816_pointer_forge.html':
            body = (ROOT / 'p816_pointer_forge.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return
        if path == '/p815_pointer_carriers.html':
            body = (ROOT / 'p815_pointer_carriers.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return
        if path == '/p814_bit_channel.html':
            body = (ROOT / 'p814_bit_channel.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return
        if path == '/p813_arbitrary_rw.html':
            body = (ROOT / 'p813_arbitrary_rw.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return
        if path == '/p812_bidirectional_rw.html':
            body = (ROOT / 'p812_bidirectional_rw.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return
        if path == '/p682_fontface_canvas.html':
            body = (ROOT / 'p682_fontface_canvas.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return
        if path.endswith('.html') or path.endswith('.js'):
            cand = ROOT.parent / path.lstrip('/')
            if not cand.is_file():
                cand = ROOT / path.lstrip('/')
            if cand.is_file():
                body = cand.read_bytes()
                ct = 'text/javascript' if path.endswith('.js') else 'text/html; charset=utf-8'
                self.send_response(200)
                self.send_header('Content-Type', ct)
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                self.wfile.write(body)
                return

        # N26 (2026-12-03): crosstalk/session probes file
        if path == '/n26_probe_asset.txt':
            body = b'N26 asset body\n'
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(body)
            return

        if path == '/beacon' or path.startswith('/beacon/'):
            qs = parse_qs(parsed.query)
            msg = qs.get('m', [''])[0] or qs.get('d', [''])[0]
            tag = path.replace('/beacon/', '').replace('/beacon', '')
            if tag:
                msg = f'{tag}: {msg}' if msg else tag
            self._log_beacon(msg)
            self.send_response(204)
            self.send_header('Content-Length', '0')
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            return

        # v674-kit payloads (cobrajet302gt delivery, run rules stamped in the
        # kit pages): exact filenames only, no traversal
        if path.startswith('/payloads/'):
            name = path.split('/payloads/', 1)[1]
            allowed = {
                'v674_ctrl.png', 'v674_leak.png', 'v674_trunc.png',
                'v674_apng_ctrl.png', 'v674_apng_slack.png',
                'v674_apng_trunc.png', 'v674_multiidat.png',
            }
            if name in allowed:
                kit = ROOT / 'v674-kit' / 'payloads' / name
                if kit.is_file():
                    data = kit.read_bytes()
                    self.send_response(200)
                    self.send_header('Content-Type', 'image/png')
                    self.send_header('Content-Length', str(len(data)))
                    self.send_header('Cache-Control', 'no-store')
                    self.end_headers()
                    self.wfile.write(data)
                    return

        if path.startswith('/src/'):
            # 2026-12-12ao: boot_native_stage loads 'src/poc/payload.js' RELATIVE to
            # the page (no /document prefix after the guide rewrite) — map /src/<x>
            # into the V14-research served tree so the internal load succeeds.
            src_path = (ROOT / '..' / '..' / '..' / 'V14-research' / 'exploit' / 'host' / 'document' / 'en' / 'ps5' / 'src').resolve()
            cand = src_path / path.split('/src/', 1)[1].split('?')[0]
            try:
                if cand.is_file():
                    data = cand.read_bytes()
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/javascript; charset=utf-8')
                    self.send_header('Content-Length', str(len(data)))
                    self.send_header('Cache-Control', 'no-store')
                    self.end_headers()
                    self.wfile.write(data)
                    return
            except OSError:
                pass

        if path.startswith('/elnino/'):
            # 2026-12-22: ElNino local mirror — serve the BreadJS/elnino tree
            # (cloned at PS5-1410/elnino) so the JB runs from OUR lane without
            # the 45.56.67.85 DNS dependency. Static files with MIME mapping.
            rel = path.split('/elnino/', 1)[1] or 'index.html'
            elnino_root = (ROOT / '..' / '..' / '..' / 'elnino').resolve()
            cand = (elnino_root / rel).resolve()
            if not str(cand).startswith(str(elnino_root)):
                self.send_error(403)
                return
            if cand.is_file():
                ext = cand.suffix.lower()
                mime = MIME.get(ext, 'application/octet-stream' if ext == '.elf' else 'application/octet-stream')
                data = cand.read_bytes()
                self.send_response(200)
                self.send_header('Content-Type', mime)
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                self.wfile.write(data)
                return
            self.send_error(404)
            return

        target = STATIC.get(path)
        if target and target.is_file():
            data = target.read_bytes()
            ext = target.suffix
            mime = MIME.get(ext, 'application/octet-stream')
            self.send_response(200)
            self.send_header('Content-Type', mime + '; charset=utf-8')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(data)
            return

        if path.startswith('/fuzzcases/'):
            fuzz_path = ROOT / path.lstrip('/')
            if fuzz_path.is_file():
                data = fuzz_path.read_bytes()
                ext = fuzz_path.suffix
                mime = MIME.get(ext, 'application/octet-stream')
                self.send_response(200)
                self.send_header('Content-Type', mime + '; charset=utf-8')
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                self.wfile.write(data)
                return

        if path.startswith('/probe/'):
            name = pathlib.Path(path).name
            probe_path = PROJECT / 'probes' / 'phase13_webkit' / name
            if probe_path.is_file():
                data = probe_path.read_bytes()
                mime = MIME.get(probe_path.suffix, 'application/octet-stream')
                self.send_response(200)
                self.send_header('Content-Type', mime + '; charset=utf-8')
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                self.wfile.write(data)
                return

        candidate = ROOT / pathlib.Path(path).name
        probe_file = PROJECT / 'probes' / 'phase13_webkit' / path.lstrip('/')
        if probe_file.is_file():
            candidate = probe_file
        if candidate.is_file():
            data = candidate.read_bytes()
            mime = MIME.get(candidate.suffix, 'application/octet-stream')
            self.send_response(200)
            self.send_header('Content-Type', mime + '; charset=utf-8')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(data)
            return

        # v940: raw malformed HTTP responses for response-parser fuzzing.
        # Writes arbitrary bytes into the TLS stream; the socket closes when
        # the handler returns (HTTP/1.0 semantics), so EOF ends each case.
        if path.startswith('/rawresp/'):
            case = path.split('/rawresp/', 1)[1]
            raw = RAW_RESPONSES.get(case)
            if raw is not None:
                self.wfile.write(raw)
                return
            self.send_error(404, 'Not found')
            return

        self.send_error(404, 'Not found')

    def do_POST(self):
        parsed = urlsplit(self.path)
        if parsed.path.startswith('/beacon'):
            length = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(min(length, 4096)).decode('utf-8', errors='replace') if length > 0 else ''
            tag = parsed.path.replace('/beacon/', '').replace('/beacon', '')
            msg = f'{tag}: {body}' if tag else body
            self._log_beacon(msg)
            self.send_response(204)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        self.send_error(404, 'Not found')

    def _log_beacon(self, msg):
        ts = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
        line = f'[{ts}] BEACON {self.client_address[0]}: {msg}'
        print(f'\033[33m{line}\033[0m')
        with self.log_lock:
            if self.log_file:
                self.log_file.write(line + '\n')
                self.log_file.flush()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--host', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=443)
    parser.add_argument('--cert', help='TLS certificate PEM')
    parser.add_argument('--key', help='TLS private key PEM')
    parser.add_argument('--no-tls', action='store_true', help='Plain HTTP (for testing)')
    parser.add_argument('--no-dns', action='store_true', help='Do not run the DNS responder')
    parser.add_argument('--dns-port', type=int, default=53)
    parser.add_argument('--upstream', default='1.1.1.1', help='Upstream DNS for non-hijacked names')
    parser.add_argument('--blackhole-updates', action='store_true', help='DNS-blackhole game-patch + FW-update hosts (Racer Revenge base protection)')
    parser.add_argument('--default', default='p550.html',
                        help='Probe served at / and unknown /document/.../ps5/ paths; '
                             'a file of tools/browser_runner or probes/phase13_webkit')
    args = parser.parse_args()

    LOG_DIR.mkdir(exist_ok=True)
    ts = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    log_path = LOG_DIR / f'beacons_{ts}.log'
    ProbeHandler.log_file = open(log_path, 'a')

    default_file = None
    for cand in (ROOT / args.default, PROJECT / 'probes' / 'phase13_webkit' / args.default):
        if cand.is_file():
            default_file = cand
            break
    if default_file is None:
        parser.error(f'--default {args.default}: not found in tools/browser_runner or probes/phase13_webkit')
    STATIC['/'] = default_file

    certfile = args.cert
    keyfile = args.key

    if not args.no_tls and not certfile:
        certfile = str(ROOT / 'server.crt')
        keyfile = str(ROOT / 'server.key')
        if not (os.path.exists(certfile) and os.path.exists(keyfile)):
            generate_self_signed(certfile, keyfile)

    host_ip = socket.gethostbyname(socket.gethostname()) if args.host == '0.0.0.0' else args.host

    dns_thread = None
    if not args.no_dns:
        try:
            dns_server = DNSServer(('0.0.0.0', args.dns_port), host_ip, args.upstream, blackhole=args.blackhole_updates)
            dns_thread = threading.Thread(target=dns_server.serve_forever, daemon=True)
            dns_thread.start()
            print(f'DNS: hijacking {", ".join(sorted(DNS_HIJACK))} -> {host_ip} (udp/{args.dns_port}),'
                  f' other names -> {args.upstream}')
        except OSError as exc:
            print(f'DNS responder not started: {exc}', file=sys.stderr)
            print('Use --no-dns if another resolver owns udp/53.', file=sys.stderr)

    server = http.server.HTTPServer((args.host, args.port), ProbeHandler)

    if not args.no_tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile, keyfile)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        proto = 'https'
    else:
        proto = 'http'

    print(f'Serving probes at {proto}://{host_ip}:{args.port}/  (/document/<lang>/ps5/<probe> -> /probe/<probe>)')
    print(f'Beacon log: {log_path}')
    print(f'Set PS5 DNS (primary) to {host_ip} on the network profile in use; IPv6 off.')
    print('Ctrl+C to stop')

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\nStopped.')
    finally:
        ProbeHandler.log_file.close()


if __name__ == '__main__':
    main()
