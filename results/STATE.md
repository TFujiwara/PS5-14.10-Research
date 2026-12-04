# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: unknown  (re-measure with .local/1331a.lua after every boot)
- kernel_base_measured: -
- last_probe: P888
- active_question: -
- next_action: p888b — the async-font discriminator: rerun the staged P4/P5 with a genuine async font (blob URL woff2 like p887, or url() data font) so the promise continuation lands INSIDE measureText — that is the exact upstream precondition missing from p888 (local(Helvetica) resolved synchronously). If P5R w=NaN/absurd or P6R metrics change across runs, the freed-FontProxy read is live and reclaim engineering starts from the Vector<State> realloc size (sizeof(State) x capacity, p599 layout work applies)
- open_risks: -
- notes: -
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
