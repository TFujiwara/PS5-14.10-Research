# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: ELNINO-JB-LANDED
- active_question: -
- next_action: ELNINO-JB-LANDED banked: JAILBREAK LIVE on 14.23. Priority queue: (A) kstuff.elf to port 9021 (build from kstuff-ng source with 14.23 offsets + PS5 SDK + sqlite, OR test if EchoStretch published a 14.xx build), (B) post-JB probe battery via payload SDK: retest fence map + AIO + syscall surface in the granted context (our pre-JB rows = baseline for the comparison), (C) test FPKG install + FSELF loading once kstuff is in, (D) document the full serve trace + the post-JB environment for the ledger. The console stays jailbroken until power cycle — operator should decide whether to keep the session alive for payload loading or test persistence boundaries first
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
