# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: ENABLE-FIX1
- active_question: -
- next_action: ENABLE-FIX1 banked: cert blocker cleared. Operator retries Phase B host: cd E:\Proyectos\WIP\PS5-1410\V14-research\exploit; python host\host.py --port 8443 --ip 192.168.0.70 --log. Expected banner: HTTPS 8443 + DNS 53 startup + auth disabled (no tokens.txt), then first Guide fire drives main->offsets 14.23->calibration->arw->ROP. Watch SETUP/winner/drift/VERDICT-PID beacons per the Phase-B plan; 30s spacing, fresh Settings close; half mode if OOM
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
