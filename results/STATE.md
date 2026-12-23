# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: KSTUFF-SHELLDUMP-PLAN
- active_question: -
- next_action: KSTUFF-SHELLDUMP-PLAN banked: SceShellCore dump plan. Sequence: (1) send kstuff_1423.elf to elfldr 9021 (JB already live), (2) kstuff loads kernel patches + provides kernel R/W, (3) send a dump payload via elfldr (walks allproc, finds SceShellCore, dumps its mapped ELF via copyout), (4) load dump into REA/Ghidra, (5) locate the ~20 fpkg_profile VAs by pattern-matching against the 14.10 entry, (6) fill fpkg_profiles.inc entry for 0x14230000, (7) rebuild kstuff.elf with FPKG support, (8) FPKG works on 14.23. The dump payload is the immediate next artifact
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
