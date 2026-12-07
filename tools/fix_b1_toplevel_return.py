import re, pathlib
p = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\tools\browser_runner\p1041_b1_biguint64_43720.html')
t = p.read_text(encoding='utf-8')

t = t.replace(
"""// ==================== [1] 43720 trigger + reclaim control ====================
function makeCanvas(){ var c = document.createElement('canvas'); c.width = 256; c.height = 256; return c; }""",
"""function main(){
// ==================== [1] 43720 trigger + reclaim control ====================
function makeCanvas(){ var c = document.createElement('canvas'); c.width = 256; c.height = 256; return c; }""")

t = t.replace(
"""bk('DONE','B1 complete');
// single-shot page: no navigation, no reload, no timer loops""",
"""bk('DONE','B1 complete');
}
try{ main(); }catch(e){ bk('MAIN-EXC', String(e).slice(0,120)); bk('DONE','aborted in main'); }
// single-shot page: no navigation, no reload, no timer loops""")

p.write_text(t, encoding='utf-8')

js = re.search(r'<script>([\s\S]*?)</script>', p.read_text(encoding='utf-8')).group(1)
print('function main present: ' + str('function main(){' in js))
print('main() call present: ' + str('try{ main(); }' in js))
print('braces balanced: ' + str(js.count('{')) + '/' + str(js.count('}')))
print('parens balanced: ' + str(js.count('(')) + '/' + str(js.count(')')))
