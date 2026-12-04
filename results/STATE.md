# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P913
- active_question: -
- next_action: p913 read-count method was too coarse: no timer, no counter thread. p914 prospect: re-derive a small, SAFE counter-thread lane that uses the ONE thing 1199m/1199l had — a counting thread with a short budget (55 rounds, not 400k) to keep memory/cycle safety on the 14.23 loader. If the counter thread's thread-side lane causes a kill (which p897v2 has shown 3x), close the inline chain: that would prove the 14.23 loader forbids ANY userland spawn-based timing (final fence) and the kernel-rw lane closures are complete inline; the scene material or fresh 14.23 dump would be the remaining source for identifying the container system on 14.23 (vs the 547/572/624/626 upper VM shapes already banked)
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
