// ============================================================================
// p930 prelude — FontSeg ARW replica host layer (serves window.RC +
// window.recon_beacon before fontseg_06.js runs; beacons land in OUR lane).
// 2026-12-12 / bench: TFujiwara fork serve.py :443.
// ============================================================================
'use strict';
window.RC = {
  run: 'p930-' + Math.random().toString(36).slice(2, 8),
  phase: '06_fontseg',
  variant: 'sread2',
};
// recon_beacon(url, data): POST body to OUR beacon endpoint.
// Our serve.py logs POST /beacon/<tag> (tag in path, data in body) — same
// format the 11-fire ladder used, so the ledger row finds the capture.
window.recon_beacon = function (url, data) {
  var tag = url.replace('/beacon/', '') || 'RECON';
  try {
    fetch('/beacon/' + tag, {
      method: 'POST',
      body: String(data === undefined ? '' : data).slice(0, 900),
      keepalive: true,
    }).catch(function () {});
  } catch (e) {}
  try {
    var x = new XMLHttpRequest();
    x.open('POST', '/beacon/' + tag + 'i', false);
    x.send(String(data === undefined ? '' : data).slice(0, 900));
  } catch (e) {}
};
