# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: PHASEB-LADDER10
- active_question: -
- next_action: PHASEB-LADDER10 banked: 11/11 deterministic WINNER_MISS. Stage-2 non-port confirmed triple-sourced. Publish the finding to issue #77 (theirs asked exactly this in our asks (1)); draft a concise post: our 14.23 enablement ran their chain unmodified, 11 fresh-heap fires, 0/11 reclaim, zero-at-free era, cross-bench agreement with our p691-walk null. Fork work options now: (A) stage-2 rewrite for zero-wash era (live-target redirect via self-referential forge - the self+0x70 vein), (B) 43720-canvas arm adaptation of their ROP/arena/native stack (the back half of the chain is not reclaim-dependent), (C) wait for upstream. The bench is calibrated and standing by either way
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
