import pathlib
p = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\probes\phase13_webkit\p691-walk-forge-fixed.html')
raw = p.read_bytes()
print('raw len', len(raw))
try:
    t = raw.decode('utf-8')
    print('strict utf8 ok, len', len(t))
except UnicodeDecodeError as e:
    print('strict fail:', e)
    t = raw.decode('utf-8', errors='replace')
    print('replace decode len', len(t))
# the marker line starts with spaces then /* --- Step 9:
marker = b'/* --- Step 9:'
i = raw.find(marker)
print('bytes marker at', i)
if i > 0:
    print('context:', raw[i:i+90])
