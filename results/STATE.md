# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: KSTUFF-FW14-BUILD
- active_question: -
- next_action: KSTUFF-FW14-BUILD banked: kstuff_1423.elf rebuilt with FPKG_FW_14_PLUS=1 (sha bb995f36). Kernel patches + ShellCore patches for 14.23 are active. FPKG install blocked (no 14.23 profile in fpkg_profiles.inc — needs ShellCore binary analysis to derive the fpkg_profile struct for 14.23). Operator: send kstuff_1423.elf to elfldr at 192.168.0.54:9021 via python socket send. Expected: kstuff-ng welcome notification -> kernel patches applied -> r0run/CFI bypass active. FPKG notification will NOT appear (expected). After kstuff is loaded: the post-JB probe battery (fence map retest, AIO, syscall surface) runs via the payload SDK from the granted context
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
