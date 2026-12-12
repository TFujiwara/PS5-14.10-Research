import pathlib
p = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\tools\browser_runner\p927c_43720_handoff_bridge.html')
t = p.read_text(encoding='utf-8')
pairs = [
    ("load_script('https://192.168.0.70:8443/document/en/ps5/src/core.js')",
     "load_script('/document/en/ps5/src/core.js')"),
    ("load_script('https://192.168.0.70:8443/document/en/ps5/src/firmware/offsets/14.23.js')",
     "load_script('/document/en/ps5/src/firmware/offsets/14.23.js')"),
    ("load_script('https://192.168.0.70:8443/document/en/ps5/src/firmware/calibration/14.23.js')",
     "load_script('/document/en/ps5/src/firmware/calibration/14.23.js')"),
    ("load_script('https://192.168.0.70:8443/document/en/ps5/src/firmware/impl.js')",
     "load_script('/document/en/ps5/src/firmware/impl.js')"),
]
applied = 0
for old, new in pairs:
    if old in t:
        t = t.replace(old, new)
        applied += 1
t = t.replace("loaded x1 (upstream host :8443", "loaded x1 (bridged V14 tree via serve.py")
p.write_text(t, encoding='utf-8')
print('reverted', applied, 'to same-origin')
leftover = t.count('8443')
print('leftover 8443 refs:', leftover)
