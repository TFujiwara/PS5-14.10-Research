# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: ENABLE-FIX5
- active_question: -
- next_action: ENABLE-FIX5 banked: served-tree fixed. Operator reopens User's Guide (DNS already answered). Watch: GET 200 cascade (10 src files) -> arw.js spray -> SETUP beacon with pair count -> winner index check (anchor 41) -> ROP -> VERDICT PID. Persistence path ready if kernel.js chain fires (their krecon/kprobe are in tree). If a file 404s, paste which one — the load chain is exactly known now
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
