# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: KSTUFF-SEND-FAIL
- active_question: -
- next_action: KSTUFF-SEND-FAIL banked: send failed, ports timeout. Operator: check PS5 screen state. If JB is gone: re-run elnino from our mirror, wait for elfldr, immediately send kstuff.elf to port 9021. The console IP may change per boot - check DHCP. The send script is ready at E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\tools\send_kstuff.py
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
