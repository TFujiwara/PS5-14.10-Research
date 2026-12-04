# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P898
- active_question: -
- next_action: p897 v2 with the verified LIVE catalog — the eviction per-set fingerprint (PRIME+PROBE, non-transient law that 1199n showed alive even with the speculative path mitigated). Chain shape stays 1199m-law (verified on 14.10 module base layout and now confirmed byte-equal on 14.23); the remaining variable is the thr_new(455) shape itself. Add sigaction(11/12, SIG_IGN) + gate-round between phases for crash-resilience
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
