# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: SWRR-BLOCKED-CLARIFY
- active_question: -
- next_action: SWRR-DIGITAL-OWNED-but-not-installed. Operator decision: (A1) temporarily re-enable network, disable 3-layer update-block, download SWRR, then immediately re-apply 3-layer block before running Luac0re (ONLY safe if Sony has not yet shipped 14.30/14.40 which would auto-pull during the download window — we monitor with the 3-layer as a tripwire), (A2) PS App Remote Install from phone (no console connection required at download time); (E) pivot to Tier-1 WebKit probes since external material or a friend's console with SWRR preinstalled is not available. Recommended: A1 first (5 min operation, low risk if 14.30/14.40 doesn't silently drop during the window), A2 second, then E if both fail
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
