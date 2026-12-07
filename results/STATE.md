# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: UPDATE-BLOCKER
- active_question: -
- next_action: UPDATE BLOCKER workarounds prepared. Operator needs to: (1) turn off PS5 internet from Settings->Network, (2) clear the downloaded PUP from Control Center -> Downloads/Uploads -> Delete, (3) attempt USB save copy again while offline, (4) once Luac0re payload imports successfully into SWRR PS4 save data, KEEP OFFLINE for the Luac0re JIT lane (LAN-only 9026 beacon), (5) re-enable internet only when needed for cloud backup or scene material downloads — in which case the auto-update must still be off
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
