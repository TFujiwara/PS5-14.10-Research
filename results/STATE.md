# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: PKGMANAGER-ANALYSIS
- active_question: -
- next_action: PKGMANAGER-ANALYSIS banked: pkg-manager needs kstuff loaded FIRST. Load order: elnino -> kstuff.elf -> pkg-manager.elf. The tile install goes through install-helper -> AppInstUtil -> ShellCore, and ShellCore needs the kstuff patches for the FPKG hooks. The operator should: (1) re-run elnino if the JB is gone, (2) send kstuff_1423.elf (FW_14_PLUS=1 build) via elfldr 9021, (3) THEN send pkg-manager.elf via elfldr 9021, (4) check if the tile + web UI at 8844 appear. If kstuff has no notification (silent crash), the payload_get_args protocol between elnino's kernel stage and kstuff may not match - debug that first
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
