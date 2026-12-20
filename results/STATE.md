# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: UPSTREAM-PR404
- active_question: -
- next_action: UPSTREAM-PR404 banked: the zero-wash era verdict was correct for the OLD lane; gringoestrangeiro delivered the era-appropriate stage-2 via CSSSegmentedFontFace::fontRanges() reentrancy (m_cache 848B class-69 reclaim - separate path, NO contradiction with our zero-wash law which was scoped to the CAL_ADD carrier). WebProcess byte-level ARW proven [M] on retail 14.23 + JSC NativeExecutable::m_function arbitrary native entry call (cos-sin swap + GOT[14] getpid survival, no CFI). Remaining upstream blocker: native RIP/RSP pivot (setjmp return path broken by R15/m_vm overlap; real 14.23 jmp_buf layout = top suspect). OUR NEXT: (1) replicate FontSeg ARW on OUR console via our serve.py lane (fetch recon kit from pr404-fontseg branch: recon/agent/phases/06_fontseg.js + station); (2) after replication, the upstream back-half wiring the handoff wanted (backing/weak_face REAL values) becomes possible; (3) kernel R/W still open upstream too - the setjmp/jmp_buf layout is their top suspect and may need 14.23 libc dump
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
