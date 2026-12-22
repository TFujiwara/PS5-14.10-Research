# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: BLUPOINT-REVIEW
- active_question: -
- next_action: BLUPOINT-REVIEW banked: blu-point = the awaited external kernel-stage material (network-side entry, no WebKit). IMMEDIATE VALUE: vuln_test.py is firmware-independent - can confirm the three libSceNet vulns on OUR 14.23 console TODAY with no offsets (rogue DHCPv6 server + Test Internet Connection). Setup: PS5 direct Ethernet to PC, manual IP 10.77.0.2/24 gw 10.77.0.1, Windows admin PowerShell New-NetIPAddress on our NIC, then vuln_test.py --ifindex N --target-ip 10.77.0.2 --test oob (non-destructive first). CAUTION: --test overflow CRASHES the PS5 network stack by design. Path to full chain on 14.23: derive offsets from OUR OWN 14.23 SPRX dumps (tools/verify_offsets.py byte patterns) OR wait for community 14.23 offsets; kernel-stage dependency: their relapse uses AIO multi-wait UAF - our bench measured AIO credential-routing on 14.1x, may not port to 14.23; alternative kernel stage: their route-socket KASLR leak + our banked kernel surface map. Decision point for operator: run vuln_test.py OOB confirmation first (safe), then decide offsets-derivation vs wait
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
