"""Install p921 hub — Kernelkatio v22.15c StarterKit payload served directly.
Replaces the last hub with a two-tab index that also offers the p553 PoC link."""
import pathlib
import py_compile
import re
p = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\tools\browser_runner\serve.py')
t = p.read_text(encoding='utf-8')
m = list(re.finditer(r'# 2026-12-0\d[A-Z]?[a-z]?: p\d+[a-z]? hub', t))
if not m:
    raise RuntimeError('no hub found')
last = m[-1]
start = last.start()
hub_if = t.find("if path in ('/', '/index.html'):", start)
marker = t.find('</body></html>")', hub_if)
end_marker = t.find('return', marker)
end = t.find('\n', end_marker)
NEW_HUB = (
    '# 2026-12-07ad: p921 hub - Kernelkatio v22.15c StarterKit payload\n'
    "        if path in ('/', '/index.html'):\n"
    '            body = (b"<!DOCTYPE html><html><body style=color:#0f0 font-family:monospace>"\n'
    '                    b"<h2>p921 - Kernelkatio v22.15c payload runner plan</h2>"\n'
    '                    b"<ul>"\n'
    '                    b"<li><a href=/p921_kernelkatio_starterkit.html>Kernelkatio v22.15c payload (size-ladder 64..4096 B)</a></li>"\n'
    '                    b"<li><a href=/p553_cve_2026_43720_public_poc_share.html>p553 43720 full public PoC reference</a></li>"\n'
    '                    b"<li><a href=/p884_error_stack.html>p884 Error().stack deep-ret control</a></li>"\n'
    '                    b"</ul>"\n'
    '                    b"<p>ps5 side note: each size-class case is wrapped in the bench beacon law;</p>"\n'
    '                    b"<p>Kernelkatio payload auto-paginates to next ?idx=N via window.location.replace.</p>"\n'
    '                    b"</body></html>")\n'
    '            self.send_response(200)\n'
    "            self.send_header('Content-Type', 'text/html; charset=utf-8')\n"
    "            self.send_header('Content-Length', str(len(body)))\n"
    "            self.send_header('Cache-Control', 'no-store')\n"
    '            self.end_headers()\n'
    '            self.wfile.write(body)\n'
    '            return\n'
    "        if path == '/p921_kernelkatio_starterkit.html':\n"
    "            body = (ROOT / 'p921_kernelkatio_starterkit.html').read_bytes()\n"
    '            self.send_response(200)\n'
    "            self.send_header('Content-Type', 'text/html; charset=utf-8')\n"
    "            self.send_header('Content-Length', str(len(body)))\n"
    "            self.send_header('Cache-Control', 'no-store')\n"
    '            self.end_headers()\n'
    '            self.wfile.write(body)\n'
    '            return\n'
)
t2 = t[:hub_if] + NEW_HUB + t[end:]
p.write_text(t2, encoding='utf-8')
py_compile.compile(str(p), doraise=True)
print('p921 hub installed OK')
