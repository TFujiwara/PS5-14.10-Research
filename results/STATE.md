# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: ELNINO-KSTUFF-PATCHES
- active_question: -
- next_action: ELNINO-KSTUFF-PATCHES banked: kstuff-ng 14.23 support is COMPLETE in-repo (offsets + shellcore patches 36+ retail). Port plan: (1) operator runs elnino on console (DNS 45.56.67.85 + guide + breadjs.github.io/elnino + elfldr.elf at site root comes with their pages), (2) after elfldr lands: send kstuff.elf to port 9021 (ps5-payload-sdk style), (3) FPKG patch notification = success. Our serve.py can also mirror elnino locally if the operator prefers our lane. Build path for kstuff.elf: Ubuntu 24.04 + PS5 Payload SDK + sqlite 3.46.1 + clang-18/lld-18 (repo .github/workflows/build.yml is the recipe). Awaiting operator go: JB first, then kstuff
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
