# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: KSTUFF-BUILT
- active_question: -
- next_action: KSTUFF-BUILT banked: kstuff_1423.elf ready at E:\Proyectos\WIP\PS5-1410\kstuff-ng\kstuff_1423.elf (1.94 MB, sha 3f916e26...). NOTE: FPKG_ENABLE_FW_14_PLUS=0 is the default build flag — for FPKG support on 14.23, may need rebuild with =1. Send to console: elfldr listens on port 9021 (ps5-payload-sdk). Method: nc 192.168.0.54 9021 < kstuff_1423.elf OR payload-reloader. If kstuff loads: check for FPKG patch notification on console. If the FPKG FW_14_PLUS=0 blocks FPKG on 14.23, rebuild with make FPKG_ENABLE_FW_14_PLUS=1
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
