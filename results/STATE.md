# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P914
- active_question: -
- next_action: THREAD and MMAP lanes both deterministic-killed on 14.23 (thr_new at any shape, and any mem-lib access to a fresh 477-mmap region). The two remaining movable paths on the 14.23 bench are BOTH kernel-fenced: (1) sys 477 mmap container-fence (no mem-lib access, no sys 547/674/473 recognition, 624 delta +5 verified) and (2) thr_new(455) thread-lane killed at spawn. At this state, the bench has closed 14 inline routes with banked evidence; inline kernel-rw is UNREACHABLE. Return instructions: re-run any device-healthy probe from the ledger for regression checks, or after material external (dump, scene release) is available resume directly at phase24. operator might prefer join the two remaining operator-pending items (APNG report to Sony, decision on reporting the 14.23 kernel image size) while the open kernel-rw remains
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
