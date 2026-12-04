# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: unknown  (re-measure with .local/1331a.lua after every boot)
- kernel_base_measured: -
- last_probe: P893
- active_question: -
- next_action: p893 V: the probe's own stat-shape is artifact-contaminated (my send20 wrote statbuf = memory.alloc(256) WITHOUT zeroing and the sentinel-format divergence shows the artifact is not 392f's -1). 290a precedent shows the correct shape (open first with flags, then getdirentries on the fd). REWRITE p893b in 290a's shape (do not bank a closed theory from a VOID-class control). The banked discriminator lane: open('/mnt/usb0') with USB mounted returned -1 — SAME as the no-USB 290a result, so /mnt tree continues NOT-to-expose: Theory N still OPEN only via a sandbox-escape publicly known (the confused-deputy needs to be found in another process — our exec context outside the jail is a separate opening)
- open_risks: -
- notes: -
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
