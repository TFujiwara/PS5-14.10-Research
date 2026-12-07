# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P920B-CONTROL
- active_question: -
- next_action: P920B-CONTROL banked: event channel DEAD for JS-API FontFace loads on 14.23, delete-during-flight is naive no-cancel (fetch continues, face resolves post-delete, set.size correct) — CVE-2026-313577 CLOSED on this fork (trigger unreachable), residual scope: only CSS-stylesheet-driven face pools would hit another code path. English verdict doc updated (docs/VERDICT_1423_EN_20261207.md) with resolved p920b result — operator pushes final block to Discussion. Tier-1 queue continues: (1) B1 BigUint64Array 43720 read-companion probe (THE priority — only JS-native DAZ-immune read shape coupled to the live 43720 bidirectional write; addrof-grade would change everything), (2) B5 CVE-2026-65341 SVG SMIL repeatCount overflow (never probed family), (3) B4 issue-47 cross-bench post with the device-grade negative rows and the two fork fingerprints (sync-reject invalid farm + dead set-event channel)
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
