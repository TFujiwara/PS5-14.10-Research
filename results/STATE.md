# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P920-ONDEVICE
- active_question: -
- next_action: P920-ONDEVICE banked: p920 clean negative, iterateClients trigger unreachable on 14.23 (event channel inert for JS-API loads). English verdict posted to operator (docs/VERDICT_1423_EN_20261207.md). Next: (1) p920b event-channel control click — one minute, decides re-scope: if valid-font events fire, build p920c v2 delete-during-flight driver with real fonts; (2) B1 BigUint64Array 43720 read-companion probe — the only JS-native DAZ-immune read shape coupled to the live 43720 write primitive; (3) B5 CVE-2026-65341 SVG SMIL; (4) B4 issue-47 cross-bench post with the device-grade negative rows. Kernelkatio lane closed (KK-V22 + P921-ONDEVICE); FontFace CVE family now fully device-negative pending p920b re-scope
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
