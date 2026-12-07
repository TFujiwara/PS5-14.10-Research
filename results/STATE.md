# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: PENDING-UPDATE-BYPASS
- active_question: -
- next_action: Pending update bypass prepared for the Luac0re second-userland setup. Paths A and A2 (Delete the queued PUP via Control Center or Notifications) are the free, high-probability paths. If both fail, SAVE WIZARD on PC () is the only remaining resign path that bypasses the PS5-side gate. Operator action: 2 min — power drain, boot WITHOUT internet, Control Center > Downloads/Uploads, Options > Cancel and Delete on the pending PUP, restart, retry USB save copy. Do NOT install the update (kills the Luac0re JIT lane); do NOT reinstall system software (wipes the PS5)
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
