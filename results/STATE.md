# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: IDLE_TIMEOUT on both 1199a/1199b (14.23 boot) — fault-oracle child chain made no TX before 30s deadline; kernel_base_measured=UNRESOLVED this session (14.23 boot)
- kernel_base_measured: -
- last_probe: 1199B
- active_question: -
- next_action: Post-relaunch re-measure of kernel base FAILED on 14.23 (1199a+1199b both IDLE_TIMEOUT, no output before 30s). 13.60 results showed the same base/step sweep returning data in seconds on 14.10 — on 14.23 either thr_create's context gates differ (the game's SIGNAL handler block shape changed) or the chain bytes must be re-derived. The inline bench (WebKit) is complete; the Lua side still unsigned kernel base on 14.23
- open_risks: -
- notes: -
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
