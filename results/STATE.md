# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P900
- active_question: -
- next_action: The post-mmap write kill is CONFIRMED AS INSTANT, deterministic, and not dependent on write shape (word/qword/pcall/no-pcall). mmap rv returns clean but any memory-library write against that address kills the C runtime behind the Lua VM. Next: (a) test whether the SAME round survives when mmap returns but the WRITE is done via syscall-anchored gadget path instead of the Lua memory library, or (b) test whether the kill depends on the mmap FLAG set — v2 (0x12 MAP_PRIVATE|ANON) is queued in the p900 script and never reached; the mprotect syscall shape would also be a clean next-disambig
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
