# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: KK-V22
- active_question: -
- next_action: KK-V22 review banked. Kernelkatio v22.15c Telegram-starter-kit repacks our bench shapes without acknowledging any novel kernel-rw path. We continue the Tier-1 pivot: p920 313577 iterateClients driver, BigUint64Array p553-companion probe, 65341 SVG SMIL — these are the actual novel shapes that MIGHT open kernel-rw. Also recommend: notify Kernelkatio (via Telegram @KERNELKATIOS5) that v22.15c is an existing-shape repack and does not advance the stage6 stall; suggest he pivot to 313577 iterateClients driver like ours if he wants a real stage-6 bypass attempt
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
