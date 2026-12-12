# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P927D-PREP
- active_question: -
- next_action: P927D-PREP: operator clicks p927d (hub). Beacon legend: BOOT/FW/ALIAS/HANDOFF/BOOTJS/ATTEMPT/STAGE_GATE (the first real gate name!) /DIAG/DONE. STAGE_GATE names drive rung-3 design: if WEAKPTR_SHAPE_FIRST or FORM_CLIENT mismatch -> arm needs real weak_face (dead lane, option-A echo); if STAGE_CONSUMER_META or CLIENT_TABLE_META -> needs real consumer_table (also dead) — in BOTH cases design pivots to alias-direct-native (skip the font-set detour entirely: alias->pivot->targets) which the briefs option-B rewrite maps next
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
