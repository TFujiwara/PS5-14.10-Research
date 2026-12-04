"""Install p886 hub (replaces last hub)."""
import pathlib
import py_compile
import re
p = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\tools\browser_runner\serve.py')
t = p.read_text(encoding='utf-8')
m = list(re.finditer(r'# 2026-12-0[34][A-Z]?: p(\d+) hub', t))
if not m:
    raise RuntimeError('no hub found')
last = m[-1]
start = last.start()
hub_if = t.find("if path in ('/', '/index.html'):", start)
marker = t.find('</body></html>")', hub_if)
end_marker = t.find('return', marker)
end = t.find('\n', end_marker)
NEW_HUB = (
    '# 2026-12-04S: p886 hub - BroadcastChannel/WebCodecs IPC race (CVE-2026-113897)\n'
    "        if path in ('/', '/index.html'):\n"
    '            body = (b"<!DOCTYPE html><html><body style=color:#0f0>"\n'
    '                    b"p886 bc race webcodecs<br>"\n'
    "                    b\"<iframe src='/p886_bcrace_webcodecs.html' width='100%' height='900' style='border:1px solid #444'></iframe>\"\n"
    '                    b"</body></html>")\n'
    '            self.send_response(200)\n'
    "            self.send_header('Content-Type', 'text/html; charset=utf-8')\n"
    "            self.send_header('Content-Length', str(len(body)))\n"
    "            self.send_header('Cache-Control', 'no-store')\n"
    '            self.end_headers()\n'
    '            self.wfile.write(body)\n'
    '            return\n'
    "        if path == '/p886_bcrace_webcodecs.html':\n"
    "            body = (ROOT / 'p886_bcrace_webcodecs.html').read_bytes()\n"
    '            self.send_response(200)\n'
    "            self.send_header('Content-Type', 'text/html; charset=utf-8')\n"
    "            self.send_header('Content-Length', str(len(body)))\n"
    "            self.send_header('Cache-Control', 'no-store')\n"
    '            self.end_headers()\n'
    '            self.wfile.write(body)\n'
    '            return\n'
    "        if path == '/p886_worker.js':\n"
    "            body = (ROOT / 'p886_worker.js').read_bytes()\n"
    '            self.send_response(200)\n'
    "            self.send_header('Content-Type', 'text/javascript; charset=utf-8')\n"
    "            self.send_header('Content-Length', str(len(body)))\n"
    "            self.send_header('Cache-Control', 'no-store')\n"
    '            self.end_headers()\n'
    '            self.wfile.write(body)\n'
    '            return\n'
)
t2 = t[:hub_if] + NEW_HUB + t[end:]
p.write_text(t2, encoding='utf-8')
py_compile.compile(str(p), doraise=True)
print('p886 hub installed OK')
