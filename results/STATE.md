# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: unknown  (re-measure with .local/1331a.lua after every boot)
- kernel_base_measured: -
- last_probe: P884
- active_question: -
- next_action: Day 5 fully closed: 42 probes banked across day3-5 (p838-p884), the ENTIRE web-facing surface of the 14.23 User's Guide shell is device-grade mapped with zero JS-visible kernel pointer, zero corruption, zero fake-vtable deref, zero native stack addresses. Error().stack is the final JS-observable channel and it is sanitized. Front-A inline bench is EXHAUSTED — kernel-rw requires external material: the withheld 2.36MB kernel zone, the scene release (ETA Jan-1), or a 14.23 kernel dump. State doc: docs/STATE_A_B_PIVOT_20261203.md
- open_risks: -
- notes: -
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
