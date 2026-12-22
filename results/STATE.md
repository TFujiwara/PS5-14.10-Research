# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: ELNINO-RELEASE
- active_question: -
- next_action: ELNINO-RELEASE banked: PUBLIC 14.23 JAILBREAK EXISTS (BreadJS/elnino, userland R/W by SSN/Jaden Miller, elfldr payload delivery). The campaign's userland goal is delivered by the scene. New research frontier for OUR bench: post-jailbreak kernel mapping on 14.23 - our kernel fence map + AIO laws + syscall surface are the knowledge base for whatever runs after elfldr. Operator decision points: (A) run elnino directly on the console (DNS 45.56.67.85 + guide + breadjs.github.io/elnino) - first jailbreak of the bench, with our fence-map as the research follow-up; (B) keep the bench as-is and archive the campaign state; (C) contribute our kernel surface map upstream to the elnino/unknownlabs ecosystem. Note: our served probes (p923-p930) all remain valid for pre-jailbreak research on any 14.2x console
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
