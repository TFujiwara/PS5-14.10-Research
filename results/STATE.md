# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P897V2
- active_question: -
- next_action: p897v3: bisect the deterministic post-pb death. Two ops after checkpoint F: (1) ctr_buf = mmap(0x800000) — an 8MB one-shot mmap on 14.23 may be denied/kill, (2) the counter-chain build computes a 400000*16-byte ROP stack into an 8MB window. Test 1: drop TICKS to 200000 and shrink ctr_buf to 0x200000 and retry. If it still dies → thr_new shape itself needs 14.23 re-derivation; if it survives → 8MB mmap was the killer and the fingerprint is within reach
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
