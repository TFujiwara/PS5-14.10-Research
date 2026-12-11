import re
h = open(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\probes\phase13_webkit\p691-walk-forge-fixed.html', encoding='utf-16', errors='replace').read()
m = re.search(r"function b\(m\)\{[\s\S]*?\}", h)
print(m.group(0)[:900] if m else 'not found')
m2 = re.search(r"function bs\(m\)\{[\s\S]*?\}", h)
print('---')
print(m2.group(0)[:900] if m2 else 'not found')
