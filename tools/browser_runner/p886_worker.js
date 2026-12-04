'use strict';
// p886 worker (file fallback) — sole BroadcastChannel listener; every
// received SSV is destructively deserialized HERE, on the worker thread.
var ch = new BroadcastChannel('p886r');
var landed = 0;
ch.onmessage = function(e){ landed++; };
postMessage({ landed: true });
