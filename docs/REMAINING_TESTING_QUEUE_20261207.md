# THE REMAINING TESTING QUEUE — December 2026
## Full inventory of what's left to test on our bench, prioritized by P(kernel-rw)
## Prepared: 2026-12-07 · Updated offline from: docs/FIRMWARE_SCHEMA_4BENCH_CROSSREF.md
## Cross-ref to: pastawithpesto (14.10), Kernelkatio (14.22), OGScriptKid (14.23),
## TUFF (14.23), nuestro (14.22 + 14.23), Luac0re (14.23 second userland)

══════════════════════════════════════════════════════════════════════
 🎯 OBJECTIVE: userland → kernel RW → hypervisor bypass
 Current: stage 6 stall on 14.23 (addrof works, write works, arbitrary
 read blocked by DAZ + cage + no JIT), 5 benches all stall at same stage.
══════════════════════════════════════════════════════════════════════

## TIER 1 — Anything we can run TODAY (bench-healthy, no external dep)

### 🔵 (B1) BigUint64Array probe through the 43720 alias neighborhood
   - Shape: p553 Canvas UAF alias active; spray 80 live contexts, modify
     target alias, then use BigUint64Array (non-FPU) to read the
     32-GB cage-neighborhood of the alias — find any pointer-shaped bit.
   - Probability: MEDIUM (the byte level below DAZ is invisible; a full
     64-bit read could still catch some non-DAZ-flushed pointer bytes that
     happen to survive)
   - Cost: Single page, ~30 min device time
   - Band-current: matches p913 "8/8 per-set delta 0" law;
     additions include p914 "no thread headers to time"

### 🔵 (B2) run p918 (CVE-2026-112640) on device
   Already deployed (probes/phase24_jail_pfs/p918_112640_fonts.html),
   p918 hub installed in serve.py L317, but the driver hasn't run on our
   bench. Just open the User Guide page on the PS5 console.
   Probability: MEDIUM (FontCascadeFonts is the same family as the
   FontFace chain; the CVE-112640 shape kills cleanly in other benches
   but we've NOT yet driven this exact CVE in device-grade)
   Cost: 1 page load, 10 minutes.

### 🔵 (B3) run p920 (CVE-2026-313577 iterateClients) on device
   Already targetable: uses our FontFace family (same tricks we banked
   at p563/p599). The CVE-2026-313577 shape does NOT have a runtime
   guard on 14.23, so the driver is bench-healthy.
   The stage-6 stall that blocks the FontFace chain may be WHAT this
   CVE can close. Ongoing.
   Probability: MEDIUM-HIGH (2 known users have 14.00+ confirmed data on
   112640 and 313577; our own row will land the same conclusion).
   Cost: 1 page load.

### 🔵 (B4) post stage-6 cross-verification data to Kernelkatio's
   `pastawithpesto/PS5-14.10-Jailbreak-Research` issue #47
   - Our bench can confirm (or deny) his "v8 pointer claim" + the
     v9/v10/v11 cage-wall diagnosis, which is real numbers our lab has
     already banked (p600, p613, p636, p913).
   - Probability of helping his stage 6 → 7: MEDIUM. LOUD cross-bench
     verification with device tables is the quickest way to cross
     WebKit-comm a CVE that just moves stage-6 to stage-7.
   - Cost: GitHub issue + beacon log linked.
   - Currently also useful for OUR OWN stage-6/7 confirmation since
     cross-firm evidence is what makes stage-6 a REAL (not theoretical)
     blocker.

### 🔵 (B5) CVE-2026-65341 — SVG SMIL repeatCount overflow
   Not yet probed anywhere on our side. Public shape:
     <svg><animate id="sm" dur="1s" repeatCount="indefinite"/>...</svg>
     seek to a large time value with small dur → unsigned wrap.
   Probability: LOW-MEDIUM (DoS/crash class, not known as a leak lane)
   Cost: 1 page, 20 min.

══════════════════════════════════════════════════════════════════════
## TIER 2 — Anything that requires the operator to do something on the console

### 🟢 (T1) Luac0re 2.0 second-userland via SWRR CUSA03474/92
   - Requires the operator to own the game (digital or disc). Setup
     needs one-time resigning of the savedata per the remote_lua_loader
     SETUP guide (10 min).
   - Bypasses all 4 kernel fence models we mapped on 14.23 because it
     runs in ps2emu, not the WebKit web-space.
   - Probability: **HIGH**. This is the only remaining inline path
     that could produce kernel RW without external material.
   - Cost: PC setup 10-30 min, then 1 console session, 1-2 hours.

### 🟢 (T2) `p2jb kernel stage` port via Luac0re
   This is cheburek3000's port; it uses the luac0re userland entry and
   shapes a kernel-stage into it. The Luac0re JIT-exploit path bypasses
   the JIT-off webkit lane entirely.
   Probability: **MEDIUM-HIGH** once LUAC0re is in place.
   Cost: same setup as T1.

══════════════════════════════════════════════════════════════════════
## TIER 3 — Actions that require external parties

### 🟡 (E1) DM OGScriptKid on X
   - He's on 14.23, the same target, and he announced "light at the end
     of tunnel". No public file.
   - Probability of getting a usable path: LOW. No public file; likely a
     private announcement. But if he has a stage-6→7 path, cross-check.
   - Cost: 1 DM.
   - Currently blocked because he hasn't released.

### 🟡 (E2) Ask Kernelkatio for verbatim JS + the exact p6 stage-7 attempt
   - Their v8/v9/v10/v11 backward-sweep chain is correct in aiming; we
     can confirm the bench-diagnosis. But their methods (backward sweep
     over the backing store) hit a cage wall. We can still send the
     same cross-audit no-Method path to the same audience.
   - Probability of getting a fixed shape: LOW.
   - Cost: 1 DM.

### 🟡 (E3) 14.23 kernel dump acquisition
   - 130 MB needed. Not from our side.
   - Probability: HIGH if it happens. This is the most straightforward
     unlock. Currently external.
   - Banked escape paths once it lands: 4 fence models bypassed through
     a real kernel read, kernel-rw to the full 130 MB of the 14.23 image.

### 🟡 (E4) Scene release Jan-1/Jordy (or the "light at the end of tunnel" claim)
   - External; ETA Jan-1, 2027 Jordy. No public file.
   - Probability of being usable in 2027: HIGH, from what community
     reported.
   - Cost: 0. Wait.

══════════════════════════════════════════════════════════════════════
## TIER 4 — Anything else we haven't begun

### 🔵 (D1) GHIDRA RE-audit of our 14.23 kernel-dump when available
   (blocked on T/T1/T2; we already have the 14.22 kernel audit packages
   banked in the repo, so this is just a delta diff)

### 🔵 (D2) Older CVEs at 14.23 that were banked as range-out
   - YarP2JB is range-out (9.00-12.70)
   - Kernelkatio's work on 14.22 does not cross-firm to our 14.23
   - CVE-2026-113897 (BroadcastChannel) is unreachable (WebCodecs stripped)
   - CVE-2026-113901 (WebRTC) unreachable
   - Stage-7 CVEs from the WSA-2026-0007 batch still open, but the cross
     fence model and the kernel audit need external tooling to pass stage 7.

### 🔵 (D3) the pending "screenshot OGScriptKid sent" — not a probe
   We don't store his bench; our stage-6 stall is the same shape across
   five benches. Cross-bench evidence would still be useful.

══════════════════════════════════════════════════════════════════════
## WHAT WE'VE ALREADY TESTED (do NOT redo)

Stage 1-5 are confirmed device-grade in our bench. The 5 benches that
reached stage 6 (pastawithpesto, TUFF, OGScriptKid, ours, Kernelkatio) all
reach stage 6 and are blocked by the same structural things: JIT-compiled-out,
DAZ-kill, 32-GB cage wall.

Kernelkatio's v9/v10/v11 backward sweep over ArrayBuffer data is a CAGE
attempt and won't work — reviewing that lane again would be the 5th
duplicate across all five benches.

Our kernel-fence is at 8 boots on 14.23 and is cross-verified via other
benches. Trying the same fence again isn't worth it.

## 14.23 bench currently parked
- p913 (per-set eviction heap lane) — resolved, 8/8 delta 0, 7/7 sets
- p914 (safe counter thread) — killed, deterministic ×7 boots
- p915 (624-delta per-syscall) — resolved, 13 shapes 0 delta, only mmap moves 624
- p917 (CVE-2026-112697 CSSStyleSheet cross-doc) — resolved, NotAllowedError
  guard (fork-added, not upstream 2.54.3)
- p918 (CVE-2026-112640) — driven no crash; row banked
- p919 (Kernelkatio 46341 ladder) — deployed, probe ready; expected close
- p884 (Measure/FontCascade fonts) — banked, deterministic; row closed
- p617-p915 (FontFace / CVE-2026-312202) — already banked
- p553 (43720 Canvas UAF) — CONFIRMED (21/21 cross-firm)

## The bench has reached stage 6 stuck; 5 benches with same stall shape.
## Kernel-rw stage is an inline block until external material arrives.
## Progress will continue when:
   - a 14.23 kernel dump is banked (130 MB)
   - the scene releases a 14.23-stage chain
   - Luac0re 2.0 second-userland gets driving on CUSA03474/92
   - a cross-bench stage-7 sample comes in (OGScriptKid's)
