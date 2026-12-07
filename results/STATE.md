# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: B5-ONDEVICE
- active_question: -
- next_action: TIER1-COMPLETE: every reachable CVE family on 14.23 is now device-negative (43720 write-only with DAZ+float32 field machinery; 112637 deterministic; 112697 fork guard; 112640 no crash; 313577 dead event channel; 113897/113901 stripped; 65341 seek not honored). The bench is formally at the structural stage-6-to-7 stall alongside the other independent benches. Remaining actions: (1) B4 cross-bench post to pastawithpesto issue #47 with the 5 device-grade negative rows and the 4 fork fingerprints (dead set-event channel, DAZ layout law, SMIL seek un-honored, includes post-fix vs splice pre-fix cherry-pick divergence); (2) optional re-post of the EN verdict with ADDENDUM (B1) + ADDENDUM 2 (B5); (3) watch scene channels for external kernel-stage material (Jordy Jan-1, OGScriptKid stage-6, Kernelkatio claims) - no further inline browser-side lane is open on this firmware
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
