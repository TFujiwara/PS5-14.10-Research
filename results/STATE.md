# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: KERNELKATIO-V8
- active_question: -
- next_action: KERNELKATIO v8.0 pointer claim parked awaiting (1) full 64-bit BigUint64Array outputs, (2) verbatim JS read path, (3) firmware build ID, (4) confirmation whether reads were from on-device sandbox or external debugger. Meanwhile: p918 (CVE-112640 FontCascadeFonts) run on console pending, p920 (CVE-313577 iterateClients) driver pending, Luac0re 2.0 second-userland setup pending operator decision on CUSA03474/92 — the p2jb kernel stage via Luac0re is the highest-probability kernel-rw path not yet fenced by our own 8-boot evidence
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
