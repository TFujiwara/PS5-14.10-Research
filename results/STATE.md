# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: ENABLE-FIX3
- active_question: -
- next_action: ENABLE-FIX3 banked: DNS responder live. The full Phase-B stack is now complete on our copy: certs (ENABLE-FIX1) + combined PEM (ENABLE-FIX2) + fakedns (ENABLE-FIX3) + 14.23 firmware files (ENABLE-14.23). Operator: stop any old serve.py (port 53), then cd E:\Proyectos\WIP\PS5-1410\V14-research\exploit; python host\host.py --port 8443 --ip 192.168.0.70 --log --dns. Watch for '[fakedns] redirect manuals.playstation.net -> 192.168.0.70' when the Guide opens — that is the DNS lane working. Then the per-fire loop per Phase-B plan (one fire, 30 s spacing, fresh Settings, watch SETUP/winner/drift/VERDICT-PID)
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
