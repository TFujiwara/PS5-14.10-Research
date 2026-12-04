# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P915
- active_question: -
- next_action: Final state: 624-fingerprint closed (zero other-viewport trigger), thr_new killed, mmap-fenced, 547/572/673/674/473 hardened; inline kernel-rw WINDED on every observable lane. Next moves: (a) pending operator item — the APNG-killer report to Sony (template already written); (b) any fresh 14.23 dump acquisition (>= 130MB as per p895's dense map — shape prescription banked), or (c) the scene's Jan-1 release. The inline bench has zero remaining kernel-reachable paths
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
