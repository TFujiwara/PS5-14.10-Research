# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: OGSCRIPTKID
- active_question: -
- next_action: 4-bench cross-firm confluence map complete (docs/FIRMWARE_SCHEMA_4BENCH_CROSSREF_20261207.md). Options: (A) DM OGScriptKid to learn his stage-6→7 path if he has one (he has no file, no public repo — unverified, not cross-checkable), (B) run p918 (112640) + p920 (313577) on device — driver pending, bench-healthy, (C) post stage-6-stall cross-verification in pastawithpesto's issue #47 to help him un-block at stage-7, (D) Luac0re 2.0 second-userland on CUSA03474/92 — HIGH P(kernel-rw), bypasses all 4 kernel fences we mapped
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
