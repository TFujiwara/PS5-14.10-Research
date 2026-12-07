# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: TIER1-PIVOT
- active_question: -
- next_action: TIER1-PIVOT: pivot from Luac0re (blocked by SWRR license) to Tier-1 WebKit probes. Order: (1) p920 CVE-2026-313577 iterateClients driver — deploy first, highest bench expectation since FontFace family (p599) is our owned territory and the CVE has no runtime guard on 616.1.27.211.1; (2) B1 BigUint64Array 43720-companion — the only DAZ-bypassing read shape, directly coupled to the active 43720 write primitive; (3) B5 CVE-2026-65341 SVG SMIL — fresh probe family, crash-class, may open a new Type Confusion column; (4) B4 issue #47 post once we have cross-bench device-grade rows. All browser-side, no game dep, all reachable on device today
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
