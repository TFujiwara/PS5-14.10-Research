# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: KK-V32V42
- active_question: -
- next_action: KK-V32V42 banked: KernelKatio v32-v42 batch reviewed, 12/12 structurally void, source-grade S. Optional p922 device debunk (ImageBitmap neuter fingerprint + v32 fake-SUCCESS demo on device) prepared to offer. Issue #77 could carry the false-positive-machine warning for the community. Campaign status unchanged: Tier-1 complete, structural stage-6->7 stall, waiting on external material (Jordy Jan-1 / OGScriptKid stage-6 / cross-bench responses on #77)
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
