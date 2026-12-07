# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: HTOS-SETUP
- active_question: -
- next_action: HTOS garlicsaves.com resigning path prepared for SWRR digital + 14.23 kernel-fence bypass testing. Operator actions: (1) register garlicsaves.com, (2) add profile with PSN Account ID hex, (3) go to Luac0re tab, (4) upload SLUS-20268 + .bin pair from our Luac0re_setup folder, (5) pick profile + click Resign, (6) monitor SSE log, (7) download the result ZIP once done, (8) copy savename/savename.bin to a FAT32 USB, (9) plug into PS5 and import via Settings Saved Data (PS4), (10) boot SWRR → OPTIONS → HALL OF FAME, watch for the Luac0re banner, (11) confirm port 9026 beacon, (12) run p913_luac0re_getpid.lua to bank the Luac0re-on-14.23 device confirmation, then drive the 4-kernel-fence bypass battery from ps2emu lane
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
