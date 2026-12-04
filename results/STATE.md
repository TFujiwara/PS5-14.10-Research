# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: unknown  (re-measure with .local/1331a.lua after every boot)
- kernel_base_measured: -
- last_probe: P886
- active_question: -
- next_action: WSA-2026-0007 sweep continues with non-WebCodecs candidates: the ACE-class UAFs (323265/328141/323377/322120/324150) and sandbox-escape (328129) have no public recipe (Bugzilla restricted) — approach is component fingerprint: identify which subsystem each bug ID hits via leak-fed hints (credit lines: Rohlf/Anthropic = JSC/oracle candidate, Euntae Jang = Graphics/Canvas family, Luke Francis @lukefr09 multiple = display/WebGL?), then write census probes per suspected subsystem. Also: CVE-2026-112626 (328141, Citadelo credit) and the race 323986. Bench still at zero kernel pointers
- open_risks: -
- notes: -
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
