import pathlib
ROOT = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\tools\browser_runner')
p = (ROOT / '..' / '..' / '..' / 'V14-research' / 'exploit' / 'host' / 'document' / 'en' / 'ps5')
print('raw:', p)
r = p.resolve()
print('resolved:', r)
print('exists:', r.exists())
print('core.js there:', (r / 'src' / 'core.js').exists())
