# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P901
- active_question: -
- next_action: p902 discriminator lives in the MMAP ITSELF (not the accesses): the p99 series mmap is called via the loader's make_syscall(477) dispatch — but the same shape with fd=0/ESPN clean in p899's first round worked clean, reads ok then; therefore the differential vs 14.10/14.22 needs fresh kernel evidence. The practical shape: write the syscall 477 DIRECTLY via native.fcall_with_rax (removing the load's syscall.pipe wrapper), then read/write via the gadget catalog instead of the Lua memory library — if those survive, the kill is inside the memory library's C code itself on 14.23 loader — a USERLAND UDP (Lua loader) bug, not the kernel at all
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
