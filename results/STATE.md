# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: KERNELKATIO-V911
- active_question: -
- next_action: KERNELKATIO v9/v10/v11 openly-probe critical technical review banked (docs/KERNELKATIO_V9_V10_V11_TECH_REVIEW.md). Kernelkatio's goal is correct but they target the wrong lane; on this fork the JSC-backward sweep CANNOT be done from pure JS to reach any header lane. The only remaining JSC-side kernel-rw avenue: BigUint64Array probes of the p553 Canvas 43720 alias zone (p913 showed the correct shape but was mis-diagnosed); and Luac0re 2.0 second-userland SWRR CUSA03474/92 + p2jb kernel stage that bypasses the 14.23 fences entirely. Operator decision needed on p918 (CVE-112640 FontCascadeFonts) run on console pending, p920 (CVE-313577 iterateClients) pending
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
