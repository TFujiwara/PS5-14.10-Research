# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: B1-ONDEVICE
- active_question: -
- next_action: B1-ONDEVICE banked: branch Z confirmed — DAZ flush is hard on every Canvas2D State read path (band valid only on raw typed-array copies, not on State); the addrof-class read lane at the 43720 alias is CLOSED device-grade. New evidence of fork divergence: 14.23 POST-fix includes(-1n) (TypedArray wrap fixed) while splice realm-stale is still PRE-fix. Verdict doc updated (docs/VERDICT_1423_EN_20261207.md). Next Tier-1: (1) B5 CVE-2026-65341 SVG SMIL repeatCount overflow driver — fresh family, last open lane; (2) B4 issue-47 cross-bench post with all device-grade negative rows. If B5 lands negative: the 14.23 WebKit bench is 100% device-negative across every reachable CVE family and the campaign formally converges on site-6-era structural stall
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
