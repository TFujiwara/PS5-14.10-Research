# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: KERLAPSE-V86
- active_question: -
- next_action: KERLAPSE-V86 banked (S): KerLapse V86 is a UI mock — public 43720 desynchronized-variant trigger + hard-coded dummy addrof + missing window.addLog crash. Nothing new for the bench; candidate one-liner for issue #77 community warning. Campaign status unchanged: upstream V14.00-v14.23-Research ingested (stability recipe + 14.23 enablement plan delivered), p923 FontFace-reclaim+fingerprint check offered as next device action, kernel R/W remains the open gap
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
