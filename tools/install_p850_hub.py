"""Install p850 hub (replaces p841 hub)."""
import pathlib
import py_compile

p = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\tools\browser_runner\serve.py')
t = p.read_text(encoding='utf-8')

start = t.find('# 2026-12-03s: p841 hub')
assert start > 0, 'p841 hub comment not found'
hub_if = t.find("if path in ('/', '/index.html'):", start)
assert hub_if > 0
marker = t.find('</body></html>")', hub_if)
assert marker > 0
end_marker = t.find('return', marker)
assert end_marker > 0
end = t.find('\n', end_marker)
assert end > end_marker

NEW_HUB = (
    '# 2026-12-03t: p850 hub - DataListButton UAF (CVE-2026-64783 probe)\n'
    '        if path in (\'/\', \'/index.html\'):\n'
    '            body = (b"<!DOCTYPE html><html><body style=color:#0f0>"\n'
    '                    b"p850 datalist UAF<br>"\n'
    '                    b"<iframe src=\'/p850_datalist_uaf.html\' width=\'100%\' height=\'900\' style=\'border:1px solid #444\'></iframe>"\n'
    '                    b"</body></html>")\n'
    '            self.send_response(200)\n'
    "            self.send_header('Content-Type', 'text/html; charset=utf-8')\n"
    "            self.send_header('Content-Length', str(len(body)))\n"
    "            self.send_header('Cache-Control', 'no-store')\n"
    '            self.end_headers()\n'
    '            self.wfile.write(body)\n'
    '            return\n'
    "        if path == '/p850_datalist_uaf.html':\n"
    "            body = (ROOT / 'p850_datalist_uaf.html').read_bytes()\n"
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
print('p850 hub installed OK')
