# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P897
- active_question: -
- next_action: p897 VOID (two attempts, no runtime state). Next on relaunch: (a) first re-derive the gadget bases live via dynlib_get_info shots on THIS process (593 +0x108 returns the module base the loader sees — but the loader process is the LUA VM, which has its OWN eboot not the kernel one the ROP gadget catalog assumes; the 1199 catalog predates the 14.23 loader rebase so all gadget offsets CANNOT be trusted as-is), (b) rebuild p897 with the actual gadget map from dynlib_get_info and a SAFE retry shape that traps between phases
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
