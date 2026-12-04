# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P908
- active_question: -
- next_action: p909: with sys 547/674 now PRESUMED hardened/removed on 14.23, the ONLY remaining sys-signal for a region map state is a memory-library-fenced CPA/texture lane... sys 675 is a no-arg minimal bump; p902's 624 VM-timestamp gave rv=3376 as a delta signal before/after the mmap — check the same timestamp-WRAP: pre-477 first read 624, then mmap fresh, then post-477 read 624 — if 624's CRM bumped a lot during the mmap ops, the delta tells us how many kernel vm_map ops 477 caused on 14.23 — the audit's 624-canonical-plus5-per-mmap' law confirms per-mmap delta; if 14.23 gives delta <= 5 (or 0) then 477 UNBOUND to vm_map; >5 → 477 walked more
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
