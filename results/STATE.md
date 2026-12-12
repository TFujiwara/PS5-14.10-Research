# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P927D-CLOSE
- active_question: -
- next_action: P927D-CLOSE banked: campaign verdict for 14.23 userland = structural close under current measured bug classes. Post the rung-2 close to issue #77 (their chain stage-2 + our rung-2 gate map converge on the SAME conclusion from independent benches). Then: (1) watch upstream for 14.2x leak lanes; (2) watch scene (Jordy Jan-1, kernel-stage material); (3) keep the bench standing - all infrastructure (certs/fakedns/tree/14.23 firmware) persists for any future stage-2 attempt
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
