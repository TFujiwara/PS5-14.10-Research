"""Install p840 hub (replaces p832 hub)."""
import pathlib
import py_compile

p = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\tools\browser_runner\serve.py')
t = p.read_text(encoding='utf-8')

start = t.find('# 2026-12-03n: p823 hub')
if start < 0:
    # try any other hub-comment form
    for marker in ('p832 hub', 'p82 hub', 'p81 hub'):
        start2 = t.find('# 2026-12-03' + marker[:4])
        if start2 > 0:
            start = start2
            break
assert start > 0, 'hub comment not found'
hub_if = t.find("if path in ('/', '/index.html'):", start)
assert hub_if > 0
marker = t.find('</body></html>")', hub_if)
assert marker > 0
end_marker = t.find('return', marker)
assert end_marker > 0
end = t.find('\n', end_marker)
assert end > end_marker

NEW_HUB = (
    '# 2026-12-03r: p840 hub - live state-stack walk\n'
    '        if path in (\'/\', \'/index.html\'):\n'
    '            body = (b"<!DOCTYPE html><html><body style=color:#0f0>"\n'
    '                    b"p840 live state walk<br>"\n'
    '                    b"<iframe src=\'/p840_live_state_walk.html\' width=\'100%\' height=\'900\' style=\'border:1px solid #444\'></iframe>"\n'
    '                    b"</body></html>")\n'
    '            self.send_response(200)\n'
    "            self.send_header('Content-Type', 'text/html; charset=utf-8')\n"
    "            self.send_header('Content-Length', str(len(body)))\n"
    "            self.send_header('Cache-Control', 'no-store')\n"
    '            self.end_headers()\n'
    '            self.wfile.write(body)\n'
    '            return\n'
    "        if path == '/p840_live_state_walk.html':\n"
    "            body = (ROOT / 'p840_live_state_walk.html').read_bytes()\n"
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
print('p840 hub installed OK')
