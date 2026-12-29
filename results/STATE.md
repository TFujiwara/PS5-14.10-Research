# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: HV-RE-VALUE
- active_question: -
- next_action: HV-RE-VALUE banked: HV binary adds a second RE dimension but does not replace kernel bug hunting. The kernel (FreeBSD) remains the primary target for R/W. The HV binary is useful for: understanding fence enforcement (NPT), finding HV bugs (ring -1 = ultimate prize), and future firmware diffing (14.23-HV vs 14.42-HV shows what Sony patched). The scene context: blu-point patched in 14.42 = Sony is patching at the libSceNet level; elnino works on 14.23 = WebKit surface still open; the HV may not have changed between 14.23 and 14.42 (the blu-point patches were in libSceNet, not the HV). Check: diff the HV binary against 14.42 firmware to see if the HV itself changed
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
