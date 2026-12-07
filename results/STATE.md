# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: QUEUE
- active_question: -
- next_action: REMAINING_TESTING_QUEUE MD fully authored (docs/REMAINING_TESTING_QUEUE_20261207.md). Tier 1 items can run TODAY on device (B1 BigUint64Array, B2 p918 driver, B3 p920 313577, B4 cross-issue post, B5 SVG SMIL). Tier 2 requires operator owning CUSA03474/92 (Luac0re 2.0 second-userland). Tier 3 needs external material (kernel dump, OGScriptKid, Kernelkatio, Jordy). Bench is healthy and the user should choose which Tier-1 to run first or open the Luac0re setup
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
