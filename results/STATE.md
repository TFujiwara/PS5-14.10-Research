# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P902
- active_question: -
- next_action: The syscall lane is ALIVE and the memory lane kills — the mystery is narrowed to an ORACLE shape: sys 547 denying a freshly-mapped region means the kernel mmap path on 14.23 got re-routed under a container where sys 477's return VA is NOT in the process vm_map. Test next: use the gadgets ROP path to do the READ and WRITE without the Lua memory library (all inline memory calls via the thr gadget chain instead) — if kill persists, that's KERNEL-LEVEL and we have a fresh-mmap container-mismatch view; if kill disappears, the memory library itself is the 14.23 loader bug, and everything p899-p901 is explained by the loader's own bypass, not a kernel fault
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
