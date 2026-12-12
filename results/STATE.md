# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P927C-RUNG1
- active_question: -
- next_action: P927C-RUNG1 banked: rung-1 green. Author p927d rung-2: REAL pivot attempt with the upstream native stack loaded WITHOUT arw.js — supply handoff from rung-1 but the pivot path needs REAL data: (1) resolve_kernel(module) needs module base; the 43720 arm's honest source of weak_face/backing/packed_properties must come from real behavior or skip what's not used; inspect the就地 consumer_table/op/max meta condition: op=1/max=512 are writable bytes (alias write), consumer_table needs a REAL heap VA in the range... build rung-2 from the minimal-scope-first principle: subsystem one is read_client_module — actually no; rung-2 should be: runner that calls boot_native_stage on our handoff with a FRESH plan and EVERY beacon per step, catching the first throw = the first unknown depth; that informs real-structure needs immediately
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
