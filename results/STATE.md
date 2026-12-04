# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: unknown  (re-measure with .local/1331a.lua after every boot)
- kernel_base_measured: -
- last_probe: P885
- active_question: -
- next_action: Sweep the WSA-2026-0007 (26 CVEs, Nov-2026, pre-2.54.3) for further canvas/FONT/DOM-orphan reachability candidates present in 616-era builds — face UAF siblings of 317465/322120/323265/328141, race candidates 323986, type-confusions 308231/321609, sandbox-escape 328129 (bug IDs; reachability gate = API census first, then recipe)
- open_risks: -
- notes: -
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
