# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P912
- active_question: -
- next_action: the 14.23 mmap shape map is now COMPLETE, everything else returned -1 on both the mapped AND the module-base region. The session's answer for the operator: the sys-lane is BUILT to allow mmap, track it in 624, but deny ANY query or access from userland. The p899-p912 series (14 runs, 8 boots) is a complete banked set controlling where kernel-rw is BLOCKED on 14.23; the remaining shift is only in the PRIME+PROBE per-set eviction fingerprint (p897 v2 pre-requisite p898 gadget map verified) or a 14.23 kernel dump — everything else is closed
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
