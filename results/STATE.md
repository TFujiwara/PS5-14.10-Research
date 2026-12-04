# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: unknown  (re-measure with .local/1331a.lua after every boot)
- kernel_base_measured: -
- last_probe: P889
- active_question: -
- next_action: Second API-stripped subsystem confirmed (WebCodecs p886, WebRTC p889) — the 14.23 fork keeps only a minimal media-free browser profile. Advisory candidates remaining are recipe-less. Next discriminator: URL.createObjectURL + MediaSource/MSE (media pipeline adjacent, also never censused) as the last never-tested subsystem with a CVE in the WSA-0007 family; if stripped too, the fork's reachable JS surface is fully enumerated and inline work ends at device-grade completeness
- open_risks: -
- notes: -
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
