# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: PUP-DECRYPT-VALUE
- active_question: -
- next_action: PUP-DECRYPT-VALUE banked: pup-decrypt reviewed. It is the standard firmware-porting tool: run on jailbroken console with the target PUP on USB, get decrypted kernel+ShellCore+SPRX, derive offsets, build the port. CHICKEN-AND-EGG: for a NEW firmware (15.02), you need a JB on that fw to run pup-decrypt — solved by community sharing (someone decrypts first and shares) or by porting the previous JB's WebKit bugs forward. For 14.23 specifically: we CAN decrypt the 14.23 PUP now (JB is live). This gives us: kernel ELF for RE, ShellCore ELF for FPKG profiles, libSceNet for blu-point offsets, libSceNKWebKit for the WebKit chain. The decrypted PUP is the foundation for ALL per-firmware offsets. VALUE: HIGH for future firmware support, MEDIUM for current 14.23 (we already have device measurements but the decrypted kernel gives us the kernel code we never had)
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
