# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P927D-GATE4
- active_question: -
- next_action: P927D-GATE4 banked: author p927d-v3 = stub payload.js (poc_run returns null) served at /document/en/ps5/src/poc/payload.js (backup the original), rerun p927d — boot stage should then walk resolve_kernel/locate_stage with only handoff+targets and either reach the pivot attempt or expose the next REAL gate (module needs). The module address chain (read_client_module cross-check) still gates everything upstream of the pivot - expect it to throw there unless the synthetic weak_face happens to pass (unlikely)
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
