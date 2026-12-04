# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P905
- active_question: -
- next_action: p906: the ONLY remaining discriminator — sys 473 madvise/MADV_WILLNEED on the mapped region to see if the kernel's BOM exists, or use a NEW mmap shape (flags -1, i.e. fd=-1/prot=0, or via a DIFFERENT syscall depending on the 14.23 loader — maybe sys 649 handles GPU mmap differently). All 6 boots confirm: on 14.23, a 0x1002 mapped mmap region is not recognized by sys 547/572 and any memory-library access kills the process. The load is not killed when the mmap succeeds, or else the system would have failed earlier. The post-boot kernel region is fenced
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
