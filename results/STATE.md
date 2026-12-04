# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P910
- active_question: -
- next_action: p911: switch lane to syscalls only ALL the way through (no memory-alloc operations, but also compare sys 477 with an EXPLICIT flag 0x1050 (which is the mmap PROT_READ|MAP_FIXED for the old 14.10 loader); if 477 still returns a pb AND memory-library-free sys 624 delta (p909 banked +5) that we verified counts the same, sys 477's own count already banked a +5 operation, and the kernel has the region in its VM map. The difference: the region's very address NEVER comes back into sys 547/674; in the 14.23 reality, some shape change in the 477 mmap is what keeps it unidentifiable, and that is the reverse of the p897-p905 reverse; only 1 path remains precision: the sys 477 CONVERSION — run sys 477 with the 14.10 canonical NOMMAP flag (prot=3, flags=0x1002, size 0x4000) TWICE IN A ROW and force delta = 10 exactly (5+5), then compare with a 0x12-flags shape: if +5 with 0x12 too (p906 said 477 0x12 returns all-1 so it's an unreachable shape), the biggest remaining test is a sys 477 with flags = 0x1000 (which was p906's shape 4 and succeeded)
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
