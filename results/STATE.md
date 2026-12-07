# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: UPDATE-BLOCK
- active_question: -
- next_action: 3-layer update-blocking setup complete (docs/UPDATE_BLOCK_LAYERS_20261207.md). Operator needs to set the manual DNS (165.227.83.145 primary + 62.210.38.117 secondary), disable all auto-update switches including Rest Mode Stay Connected, and optionally add the router DNS block. Then: boot SWRR → OPTIONS → HALL OF FAME → Luac0re banner → port 9026 → run getpid probe p913_luac0re_getpid.lua from our PC 192.168.0.49 on the LAN. This confirms the second-userland is live on 14.23 and crosses into our 4-kernel-fence bypass testing. TODO: prepare a p921_luac0re_kernel_fence_probe.lua that drives the 4 fence types (mmap 477, thr_new 455, VM query 547/572/573/674/473, counter oracle 624 delta) INSIDE Luac0re's ps2emu lane so we can bank whether the fences apply there
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
