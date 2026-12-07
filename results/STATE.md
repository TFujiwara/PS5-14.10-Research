# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: B4-ISSUE77
- active_question: -
- next_action: B4-ISSUE77 banked: cross-bench post live at pastawithpesto issue #77 with the 14.23 negative battery, the two dead-end cross-verifications their planned path needs, the state-field pointer law, and the FontFaceSet RVA gift. Tier-1 queue is COMPLETE (p920/p920b/B1/B5/921 + B4 all banked). Campaign formally parked at the structural stage-6->7 stall pending external material: Jordy Jan-1 scene release, OGScriptKid stage-6, or any external kernel-stage lane. On response from #77: (a) if they confirm lineDash survives denormals, our B1 got a follow-up lane to test lineDash through the alias on 14.23; (b) if they re-open the vtable tracker, contribute the 14.10 FontFaceSet chain; (c) watch for cross-comments
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
