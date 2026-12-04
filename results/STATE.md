# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P911
- active_question: -
- next_action: p912: with [4]'s lua arg bug fixed (add a dedicated q674 memory.alloc, not pass the module-base buffer), confirm whether 674 is also a hardened -1 (p908 said all 3 shapes of 547/674 were -1 — including 674), and decide the correct END-GAME: the region is in VM map (624 delta +5) but mem-lib access kills it, module lane survives — one KEPT lane left: if every 477 mmap returns a VA that (a) 624 counts as VM, (b) is 547-invisible, (c) is mem-lib-lethal, this behavior is a CONSISTENT FEATURE of the 477-mapped shape in the 14.23 build. The practical consequence for kernel-rw: the 477-fenced container has no engine-free userland read lane available in this bench
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
