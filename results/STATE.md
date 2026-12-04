# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: P909
- active_question: -
- next_action: p910: the 14.23 kernel says the mmap region is IN THE VM (delta +5) yet 547/674 refuse -1 AND any direct access kills; the kernel-vm_map query lane is hardened. p910's job: find ANY sys shape whose out-buffer can echo the region's backing, e.g. sys 663 evf-marshal wait DID resolve sys 593's module base cleanly in p902 and module base is reachable to mem-lib (p898 read without dying); if the fresh mmap region is IN a different container with sys 601's authid family, the loader is placed in a different UAC lane and the region's owner is a different pid — check sys 593/597 pid-tiebreaking:
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
