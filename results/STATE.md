# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: YARP2JB
- active_question: -
- next_action: YARP2JB kernel stage Is RANGE-OUT for 14.23 (docs/YARP2JB_KERNEL_STAGE_AUDIT_20261204.md). Remaining inline kernel-rw avenues: (a) p897 v3 with p898 gadgets requires a counter-THREAD that p914 just showed is fatal on the 14.23 loader x7 boots — the thread lane itself is fenced; (b) the mmap path's access-kill fence x6 boots (p899-p906) cannot be bypassed from userland; (c) 547/572/673/674/473 are hardened to -1 on 14.23. No LIVE lane remains to open kernel R/W without material external to this bench (scene 14.23 dump or Jan-1 release). Documented at docs/YARP2JB_KERNEL_STAGE_AUDIT_20261204.md
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
