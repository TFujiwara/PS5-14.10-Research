# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: HYPELVISOR-ELF
- active_question: -
- next_action: HYPELVISOR-ELF banked: hypervisor.elf analyzed as the actual SceHypervisor binary. NOT executable as a payload. The value is in RE: the NPTXO mechanism is what enforces our W^X fence, and the HV syscall interface (VMMCALL_HV_*) is what the kernel uses to communicate with the HV. If we find a bug in the HV itself, that would be a ring -1 exploit (the highest possible privilege). But this requires deep RE work on the 475KB binary. Where did the operator get this file?
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
