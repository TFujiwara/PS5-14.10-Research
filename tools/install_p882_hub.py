"""Install p882 hub (replaces p881 hub) - fixed integer handling."""
import pathlib
import py_compile
import re
p = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\tools\browser_runner\serve.py')
t = p.read_text(encoding='utf-8')
# find the LAST hub entry
m = list(re.finditer(r'# 2026-12-0[34][A-Z]?: p(\d+) hub', t))
if not m:
    raise RuntimeError('no hub found')
last = m[-1]
hnum = last.group(1)
start = last.start()
# find the hub_if
hub_if = t.find("if path in ('/', '/index.html'):", start)
# find the matching return (immediately after the </body></html>")
marker = t.find('</body></html>")', hub_if)
end_marker = t.find('return', marker)
end = t.find('\n', end_marker)
# NEW_HUB for p882
NEW_HUB = (
    '# 2026-12-04O: p882 hub - WebGL presence + toDataURL scan\n'
    "        if path in ('/', '/index.html'):\n"
    '            body = (b"<!DOCTYPE html><html><body style=color:#0f0>"\n'
    '                    b"p882 webgl dataurl<br>"\n'
    "                    b\"<iframe src='/p882_webgl_todataurl.html' width='100%' height='900' style='border:1px solid #444'></iframe>\"\n"
    '                    b"</body></html>")\n'
    '            self.send_response(200)\n'
    "            self.send_header('Content-Type', 'text/html; charset=utf-8')\n"
    "            self.send_header('Content-Length', str(len(body)))\n"
    "            self.send_header('Cache-Control', 'no-store')\n"
    '            self.end_headers()\n'
    '            self.wfile.write(body)\n'
    '            return\n'
    "        if path == '/p882_webgl_todataurl.html':\n"
    "            body = (ROOT / 'p882_webgl_todataurl.html').read_bytes()\n"
    '            self.send_response(200)\n'
    "            self.send_header('Content-Type', 'text/html; charset=utf-8')\n"
    "            self.send_header('Content-Length', str(len(body)))\n"
    "            self.send_header('Cache-Control', 'no-store')\n"
    '            self.end_headers()\n'
    '            self.wfile.write(body)\n'
    '            return\n'
)
# replace from hub_if (start of the if) to the end of the return line
t2 = t[:hub_if] + NEW_HUB + t[end:]
p.write_text(t2, encoding='utf-8')
py_compile.compile(str(p), doraise=True)
print('p882 hub installed OK')
