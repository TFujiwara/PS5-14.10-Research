# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P907
- active_question: -
- next_action: p908, the sys-547-HANG is itself an oracle-of-state: forbid the p907 shape (module base / heap alloc through sys 547), and the remaining lane for fingerprinting the fresh mmap region kernel-side is via (a) sys 674 (virtual_query_all) which p902 read;t healthy, run at pb AFTER 477 routes it in, or (b) sys 624 as a vm-map timestamp before+after the access hook: If 624 delta changes when the kernel fences the buffer, the kernel's fencing path is observable via a non-mem-lib syscall — that is a page-granular fault-like oracle readable on 14.23, NOT the original 477 fault intent
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
