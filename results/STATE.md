# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P926-PREP
- active_question: -
- next_action: P926-PREP: operator clicks p926 in the hub (serve.py already running). Beacon legend: BOOT / T1 / FARM / SPRAY / HITS (first gate - how many carriers the engine touched pre-walk) / HIT details / WALK / WALK-EXC / POST census / ALIVE / STYLE-FIXEDPOINT / DONE. Branch map: HITS=0 -> reclaim never engaged (negative M-row, rung closed); HITS>0 with POST=0 -> engine touched but wrote nothing post-walk (write lane weaker than v931 suggested - re-scope); HITS>0 with POST deltas -> THE addrof channel is LIVE on 14.23 (proceed p927 kc-increment next). Crash mid-run = note last beacon before death
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
