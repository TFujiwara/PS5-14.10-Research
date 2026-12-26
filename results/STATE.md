# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: PKGMANAGER-DISCOVERY
- active_question: -
- next_action: PKGMANAGER-DISCOVERY banked: pkg-manager found as the FPKG install layer. Operator says 'este elf carga pero no carga el tile' — the ELF loads (via elfldr 9021) but the home screen tile doesn't appear. Check: (1) does pkg-manager have 14.23 firmware support built-in or does it need offsets like kstuff? (2) does it need kstuff to be loaded first (for kernel patches) or does it use its own JB chain? (3) check the releases page for the ELF and firmware compatibility. Then send via elfldr 9021 and check if the tile + web interface appear
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
