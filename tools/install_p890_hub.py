"""Install p890 hub (replaces last hub)."""
import pathlib
import py_compile
import re
p = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\tools\browser_runner\serve.py')
t = p.read_text(encoding='utf-8')
m = list(re.finditer(r'# 2026-12-0\d[A-Z]?: p\d+[ab]? hub', t))
if not m:
    raise RuntimeError('no hub found')
last = m[-1]
start = last.start()
hub_if = t.find("if path in ('/', '/index.html'):", start)
marker = t.find('</body></html>")', hub_if)
end_marker = t.find('return', marker)
end = t.find('\n', end_marker)
NEW_HUB = (
    '# 2026-12-04X: p890 hub - final enumeration census (MSE/clipboard/input/speech)\n'
    "        if path in ('/', '/index.html'):\n"
    '            body = (b"<!DOCTYPE html><html><body style=color:#0f0>"\n'
    '                    b"p890 final census<br>"\n'
    "                    b\"<iframe src='/p890_final_census.html' width='100%' height='900' style='border:1px solid #444'></iframe>\"\n"
    '                    b"</body></html>")\n'
    '            self.send_response(200)\n'
    "            self.send_header('Content-Type', 'text/html; charset=utf-8')\n"
    "            self.send_header('Content-Length', str(len(body)))\n"
    "            self.send_header('Cache-Control', 'no-store')\n"
    '            self.end_headers()\n'
    '            self.wfile.write(body)\n'
    '            return\n'
    "        if path == '/p890_final_census.html':\n"
    "            body = (ROOT / 'p890_final_census.html').read_bytes()\n"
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
print('p890 hub installed OK')
