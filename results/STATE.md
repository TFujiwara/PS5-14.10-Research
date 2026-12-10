# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: UPSTREAM-V14
- active_question: -
- next_action: UPSTREAM-V14 banked: upstream renamed to V14.00-v14.23-Research (public release 2026-12-10), fork re-pointed. Operator question = how to make the chain stable. Answer delivered in chat: 8-point stability recipe from their own STATUS.md + 14.23 enablement checklist (verify libSceNKWebKit 14.23 build == 14.10/14.22 -> reuse offsets; else derive from operator's own PUP dump; heap-geometry calibration 14.23 bench; FontFace UAF reclaim check on 14.23 device via 1-click page). Stability metric proposal: N=20 disciplined fires, hit-rate target >70% (upstream ~30% fresh, clusters 3-4). Kernel R/W remains open upstream AND on 14.23 (our kernel-side fences apply to their ROP lane too — same WebProcess sandbox). Candidate next device action: p923 FontFace-reclaim check on 14.23 + WebKit build fingerprint
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
