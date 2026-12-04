# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P904
- active_question: -
- next_action: p905: the read-only variant; if reads also kill on the canonical sz-800000 shape then the access is fully lethal (post-mmap nothing touches it from userland while the loader lives), and the ACQUIRED mmap shape is consistent with 'sys 477 manages the region while NOTHING userland-accessible can touch it' — that means hooks at the kernel level. The kernel-override shape is consistent with a kernel driver/container fencing; 14.22-bench loader had this same shape with NO kill. Kernel-RW conclusion REGARDLESS: every p99× this session's mmap+access series is a NEW container-mismatch lever that kernel 14.23 exposes but 14.22 didn't
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
