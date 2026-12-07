# Research state

Rewrite this block with `python tools/state.py set key=value`. It is the
only memory that survives a context compaction, so keep it current and
short. Volatile values (kernel base, console liveness) carry the time they
were measured; they are measurements, not truths.

<!-- STATE:BEGIN -->
- console: unknown  (run: state.py check --ip <addr>)
- kernel_base: 0xFFFFFFFF90A00000..0xFFFFFFFF98BFFFFF (130 MB image, 2MB aligned, decode tool) + stub 0xFFFFFFFF80000000; slide +0x10A00000; measured 2026-12-04 08:38 boot (1199a/1199b/1199c, 1552 child probes, 512+528+512 all spawned)
- kernel_base_measured: -
- last_probe: LUAC0RE-DIGITAL
- active_question: -
- next_action: Luac0re digital confirmed — second-userland proceeding. Setup steps committed in docs/LUAC0RE_DIGITAL_VERIFY_20261207.md. Operator needs to: (1) resign the SWRR savedata per remote_lua_server SETUP guide (10-15 min on PC), (2) start Luac0re 2.4b from the release ZIP, (3) load SWRR into OPTIONS -> HALL OF FAME, (4) confirm port 9026 beacon from the PC (same port the browser-side Lua loader already uses), (5) drive device-grade probes: getpid fingerprint, JIT self-test roundtrip, 4-Kernel-Fence bypass test, 65-syscall surface audit, sys 624/625/626/643/676 counters. Our Stage-6->7 stall from WebKit does NOT apply to the Luac0re path — different execution context (ps2emu vs WebKit) bypasses the 4 kernel fences that blocked the WebKit-side bench. Probing target: same 14.23 kernel binary we audited. Note that kernel-stage payload is still unverified — need to propose it cross the operator (cheburek's p2jb) OR write a clean one manually from the 14.23 kernel surface
- open_risks: -
- notes: -
- observation: the p897 crash is itself a finding: nothing in the loader-audited surface prior to this has killed the loader from a plain gadget-chain mmap alone
<!-- STATE:END -->

Session start: this block, then the last ten rows of `results/INDEX.md`,
then only the document section the active question names.
