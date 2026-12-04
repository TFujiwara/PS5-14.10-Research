# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P903
- active_question: -
- next_action: p903 confirms the post-mmap kill survives gadget path AND Lua memory library — kernel-level fault, first post-mmap access is lethal on 14.23 regardless of code path. But the gadget-lane death is loadable again (the lab dies only in the access). The INNER LEAD: the sys 477 mmap returns a VA that sys 547 does not RECOGNIZE — that re-route path is the 14.23-fresh behavior. Map a different buffer entirely with a NEW mmap variant (e.g. sys 477 with size 0x1000, fd -1) and IMMEDIATELY query sys 547 on it — if sys 477's buffer is invisible to sys 547 in all 14.23 shapes, the whole opening ONLY matters if userland can find a buffer shape sys 547 DOES recognize (for example, the mmap shape from 1199m's ctr_buf — which was an 8MB 0x1002 mapping — needs the same test on the map lane)
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
