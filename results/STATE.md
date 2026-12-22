# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: ELNINO-LOCAL
- active_question: -
- next_action: ELNINO-LOCAL banked: JB ready locally. Operator sequence: (1) ensure serve.py running (it already is - the bridge run); (2) PS5 DNS stays 192.168.0.70; (3) Guide -> hub -> ElNino link; (4) watch the on-screen Logs panel (their #console) for the chain: fw-detect -> fontRanges entry -> ARW stages -> kernel stage (p12esc2-* style if their beacons fire our way) -> PID verdict -> elfldr fetch -> kernel writes; (5) after jailbreak: kstuff.elf build+send is the next move (port 9021). Backup plan if our mirror has issues: their GitHub Pages host (DNS 45.56.67.85 + breadjs.github.io/elnino). Post-JB research frontier: our fence map inside the granted context
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
