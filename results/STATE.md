# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: SWRR-BLOCKED
- active_question: -
- next_action: SWRR BLOCKED for Luac0re second-userland because operator does not have PSN. Five paths were evaluated: (A) create a free PSN account on the console (5 min) and buy SWRR digital (~30 USD) — the straightforward path; (B) obtain the physical PS4 disc Limited Run Games CUSA03474 (expensive on secondary market, 8,500 copies printed, scene-driven price spike to -400); (C) borrow or family-share SWRR with a friend (PSN primary-console share, needs friend's consent); (D) abandon the Luac0re second-userland path and pivot to the remaining Tier-1 probes (p918 FontCascadeFonts, p920 iterateClients, BigUint64Array 43720 alias probe, SVG SMIL); (E) wait for the scene Jan-1 Jordy release or a community member to cross-verify the p2jb kernel-stage on 14.23 through someone else's console. The kernel-RW goal doesn't disappear if Luac0re is blocked — we just stay on the WebKit-side stage-6 stall, which all 5 benches (ours + TUFF + Kernelkatio + OGScriptKid + pastawithpesto) independently hit
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
