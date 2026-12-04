# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: 1199AB
- active_question: -
- next_action: Kernel base re-measured this boot (130MB image at 90A00000, slide +0x10A00000, presence-only). The 130MB vs the 14.22-audited 102MB image raises a NEW question the audit never asked: does the 14.23 kernel contain a ~28MB delta beyond the withheld 2.36MB SBL/AuthMgr/Tmr zone — a new syscall block, a bigger driver set, or decompressed-compression change? Hunter-plan: this grows the audit-demand for a 14.23 kernel dump (now 130MB to cover). Inline/vehicle work otherwise complete; the two queued operator items (APNG report Sony and the resale of the mnt theory now closed) are not blocking
- open_risks: -
- notes: -
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
