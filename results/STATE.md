# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P926B-ONDEVICE
- active_question: -
- next_action: P926B-ONDEVICE banked: FontFace disclose-lane closed on 14.23 (rung-1 negative, triple-verified). Design brief pivots to option B: 43720-canvas arm feeding the upstream chain's non-reclaim-dependent back half. The rewrite (mechanical, mapped): (1) our P840/P812 alias gives bidirectional 48B + 7-doubles channel with aliasIdx stable across boots; (2) bridge needed: convert alias-state to arw_handoff-equivalent (backing view + winner carrier) OR use the alias directly to plant the ROP graph + pivot params the upstream native/call/rop/arena stack expects; (3) offsets/wk_client_ap cross-anchor (0x324db28 == our 0x724DB28) applies. Next concrete artifact: p927c design delta from the brief's option-B section + P840s alias mechanics review to draft the bridge
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
