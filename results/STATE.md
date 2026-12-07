# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P921-ONDEVICE
- active_question: -
- next_action: p921 closed negative on device (row P921-ONDEVICE). Tier-1 queue order: (1) p920 CVE-2026-313577 CSSFontFace::iterateClients re-entrant client-Vector driver — FontFace family is our territory (p599/p656), runtime guard absent on 616.1.27.211.1; drive invalid farm + re-entrant delete during loadingerror/loadingdone + adopted-sheets teardown; (2) B1 BigUint64Array 43720-companion probe — only JS-native DAZ-immune read shape coupled to active 43720 bidirectional write; (3) B5 CVE-2026-65341 SVG SMIL repeatCount overflow — fresh family; (4) B4 issue-47 cross-verify post once device rows land. Kernelkatio lane fully closed for us: KK-V22 + P921-ONDEVICE prove no novel shader in his starter kit
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
