# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: UPSTREAM-CAL
- active_question: -
- next_action: UPSTREAM-CAL banked: upstream chain ingested, enablement gate = create exploit/firmware/{offsets,calibration}/14.23.js + widen host.py regex. Calibration plan for the operator: Phase A 1 click p923-page (WebKIt build fingerprint: UA + typeof census + a few probe beacons) to decide if 14.23 WebKit binary == 14.10 build (then copy offsets 14.10 verbatim into 14.23); Phase B heuristic bench run from THEIR host (or our serve proxy) at 8443 with auth tokens on our own 14.23 console, sweep early_string_idx/early_dash_idx around (1523,1537)/(1527,1541) start candidates from 14.10 values until winner_anchor matches; Phase C device-grade run with 8-point stability recipe; then their P884 kernel payload stage; kernel R/W still open everywhere. Next concrete step: draft the 14.23 offsets+calibration files + host regex patch + the Phase-A fingerprint page
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
