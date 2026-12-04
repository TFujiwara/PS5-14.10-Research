# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P896
- active_question: -
- next_action: Sysent tail is NOT the +28MB source — that delta is data/driver territory only reachable with a 14.23 kernel dump (>=130MB per the p895 dense-mapping prescription) or the scene release. Every inline, web, syscall, and KASLR front banked on 14.23; the kernel-rw objective requires external material and the session's inline surface is at TRACE-complete state
- open_risks: -
- notes: -
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
