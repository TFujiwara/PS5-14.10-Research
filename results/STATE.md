# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: unknown  (re-measure with .local/1331a.lua after every boot)
- kernel_base_measured: -
- last_probe: P894
- active_question: -
- next_action: p894 CLOSED the last SYSCALLS review lead (record disclosure gate-off dynamically verified). Next queued: p893 /mnt USB discriminator — is the USB inserted? If yes send now via --ip 192.168.0.49 (was ConnectionRefused before the relaunch, 9026 now ALIVE — re-run send_probe after the USB lands, or bank p893 closed if the system didn't mount it) — then .local/1331a.lua kernel-base re-measure
- open_risks: -
- notes: -
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
