# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P899C
- active_question: -
- next_action: The 14.23 write path is an unmatched treasure: any uint64 write after mmap-then-no-execution kills the loader (verbose pcall never returns), while reads survive; the mmap-vs-no-mmap and prot=3/5 signals need verification in 14.23's loader-only environment (the 1199m chain on 14.10 survived 400K-tick ROP after THE IDENTICAL mmap shape). The write-path fault is REAL and REPRODUCIBLE x3 boots. Next concrete step: find the exact mmap-parameter precondition that makes the first post-mmap write lethal on 14.23; candidate differentiators: flags 0x1002 MAP_SHARED anon vs 0x12 MAP_PRIVATE, prot=3 vs prot=1, size 0x4000 vs 0x1000 — write one baseline command after each mmap variant
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
