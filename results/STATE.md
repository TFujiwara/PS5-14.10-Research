# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: ENABLE-14.23
- active_question: -
- next_action: ENABLE-14.23: operator Phase-B bench from the upstream host. Concrete command sequence (from E:\Proyectos\WIP\PS5-1410\V14-research\exploit): (1) python host\host.py --port 8443 --ip 192.168.0.70 --log (DNS needs the manuals.playstation.net hijack like our serve.py); (2) PS5 DNS primary = 192.168.0.70, open User's Guide; (3) page /document/en/ps5/ loads main.js -> offsets 14.23 -> calibration -> arw.js; first fire: watch for VERDICT/geometry drift beacons; sweep calibration indices if drift. Success = PID verdict; then kernel chain follows. NOTE: their host.py serves /document/en/ps5/ directly — our serve.py DNS hijack + their host can coexist ONLY if ports dont clash (our 443 vs their 8443). Use THEIR host for Phase B/C: it snapshots, tokens, JSONL history all integrated. Operator should confirm way before firing the first payload run
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
