import re, pathlib
p = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\tools\browser_runner\p1048_b5_smil_65341.html')
t = p.read_text(encoding='utf-8')
bad = "bk('SEEK-DONE','setCurrentTime(400000) returned \u2014 state=' + anim.getAttribute ? 'ok' : '?');"
good = "bk('SEEK-DONE','setCurrentTime(400000) returned');"
if bad in t:
    t = t.replace(bad, good)
    print('ternary bug fixed via exact match')
else:
    # fallback: regex any bk('SEEK-DONE'... line
    t2, n = re.subn(r"bk\('SEEK-DONE'.*?\);", good, t, count=1)
    print('regex fallback replacements:', n)
    t = t2
p.write_text(t, encoding='utf-8')
js = re.search(r'<script>([\s\S]*?)</script>', p.read_text(encoding='utf-8')).group(1)
open(r'C:\Users\Cristian\AppData\Local\Temp\opencode\b5.js', 'w', encoding='utf-8').write(js)
print('js extracted for node check')
