# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P927C-PREP
- active_question: -
- next_action: P927C-PREP: operator clicks p927c (hub, arriba). Legend: BOOT/CORE/FW/T1/ALIAS/R2/R3/HANDOFF-1..6/R5/DONE — any HANDOFF-* INVALID or MAIN-EXC = rung closed with reason; 6/6 VALID + R5 PASS = rung-1 device-grade M, rung-2 (synthetic->real fields + locate_stage path) designed next. Note: p927c loads the UPSTREAM 14.23 firmware files we authored — cross-checks FW beacon must show fw=14.23
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
