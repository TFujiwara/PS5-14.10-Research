# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: FIRMWARE-SCHEMA
- active_question: -
- next_action: FIRMWARE SCHEMA established: the bench's actual chain is 14.10 (3410 rows, primary pre-2026-11-30 work with ZigZagBoi1+pastawithpesto lineage) -> 14.22 (430 rows, our intermediate audit) -> 14.23 (137 rows, our CURRENT primary target, the only bench that matters now). Kernelkatio's work on 14.22 does NOT translate to our 14.23 target because the kernel binaries differ between builds. OGScriptKid is on 14.23 and shares the pastawithpesto 14.10 -> 14.23 lineage — he is the closest cross-bench counterpart at our exact target firmware. Continue p918/p920 and consider Luac0re for the 14.23-targeted second-userland
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
