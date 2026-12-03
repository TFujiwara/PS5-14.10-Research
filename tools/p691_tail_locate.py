import pathlib
t = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\probes\phase13_webkit\p691-walk-forge-fixed.html').read_text(encoding='utf-8', errors='replace')
print('len', len(t))
print('WALK count', t.count('WALK'))
idxs = []
i = 0
while True:
    i = t.find('WALK', i)
    if i < 0:
        break
    idxs.append(i)
    i += 4
print('occurrences:', len(idxs))
print('first 5:', [(i, repr(t[i:i+40])) for i in idxs[:5]])
# find walkOK var
print('walkOK count:', t.count('walkOK'))
# find verd ok tail
i = t.find("verd('ok'")
print("verd-ok at", i, repr(t[i:i+200]) if i >= 0 else '')
