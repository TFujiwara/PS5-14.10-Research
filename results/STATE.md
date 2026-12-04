# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: COVERAGE
- active_question: -
- next_action: Coverage math corrected (84.6MB true gap, 130MB 14.23 image). 9026 alive, kernel base banked (90A00000-98BFFFFF this boot, slide +0x10A00000). Vehicle still live for further runs: (a) 1199-style sweep with sub-2MB resolution inside the 130MB image to char driver-loaded sub-ranges (presence-only, cheap), or (b) rerun SYSCALLS audit key syscalls with the freshly-mastered 14.23 kernel base in proxy for the impossible 14.23 ELF. Neither inline path can yield kernel-rw without material; open to operator direction
- open_risks: -
- notes: -
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
