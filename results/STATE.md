# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P923-PREP
- active_question: -
- next_action: P923-PREP: operator clicks p923 fingerprint page on device, pastes the beacons; then (MATCH path) we copy溃疡14.10 offsets verbatim into exploit/firmware/offsets/14.23.js + placeholder calibration and patch the host.py regex (14.00|14.10|14.23) — Phase B geometry bench on the 14.23 console with their own host.py 8443 or our serve.py proxy; (DIFF path) derive offsets from operator's own PUP via REA before anything runs. Note: upstream calibration Phase Bench discipline: 30 fires max/day, 30s spacing, fresh Settings close per fire (their STATUS recipe). This is the enablement gate that must land before the upstream chain runs on our bench
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
