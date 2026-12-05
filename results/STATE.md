# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: CAMPAIGNMd
- active_question: -
- next_action: CAMPAIGN SUMMARY MD ready at docs/CAMPAIGN_SUMMARY_CROSS_REFERENCE_20261205.md. Moving ahead with the remaining inline lanes: p918 (CVE-112640 FontCascadeFonts) run, p919 (Kernelkatio canvas overflow ladder) run, then p920 (CVE-313577 iterateClients driver), and (if operator owns CUSA03474/92) Luac0re 2.0 setup. External materials (14.23 kernel dump and Jan-1 scene release) remain the unlock for kernel-rw
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
