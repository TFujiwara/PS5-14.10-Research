# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P924-1423-NOLEAK
- active_question: -
- next_action: P924-1423-NOLEAK banked: the FontFace UAF walk (the real addrof/VP source) runs its mechanism on 14.23 zero-clean — L1/L2 both 0x0, first-gate NOLEAK, same signature as 14.22. The addrof placeholders of the KerLapse mock have NO source on 14.23 via reclaim. Options for real values: (1) upstream design align: 'walk with live-target redirect' (their own open question) — the forge needs to redirect toward a LIVE engine structure, not freed memory; (2) p925 candidate: self-referential forge variant (self+0x70/self+0x90/self+0x30 pattern, PK=4 poison oracle) on 14.23 — the 14.22 capture proposed exactly this as the shared design task with pastawithpesto; (3) upstream kernel stage remains open as the alternative; confirm against issue #77. Recommended next: p925 self-ref forge driver on 14.23 — one click, HIGH class, banks the fork's ability to reach live structures
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
