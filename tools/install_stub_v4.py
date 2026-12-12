import pathlib
p = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\V14-research\exploit\host\document\en\ps5\src\poc\payload.js')
# extend the stub: also seed the arw.js globals snapshot/restore need (winner_view + stage helpers) via a tiny pre-stage block
stub = '''\
// p927d-v4 stub: null-plan payload + winner_view stand-in (option-B2 rung-3)
// The upstream poc_run and the arw.js carrier helpers (snapshot_carrier/
// restore_carrier/carrier_matches) couple to winner_view - the alias carrier
// view that only arw.js's own reclaim produces (zero-wash era cannot). This
// stub installs a 192-byte zero-filled stand-in so those helpers behave as
// "empty, stable" and boot_native_stage proceeds targets-only.
function poc_run(){ return null; }
if (typeof winner_view === 'undefined' || winner_view === null) {
  winner_view = new Uint8Array(192);
}
'''
p.write_text(stub, encoding='utf-8')
print('stub v4 installed,', len(stub), 'bytes')
