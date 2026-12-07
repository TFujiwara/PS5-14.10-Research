# LUAC0RE digital-version verification — result: YES
## Date: 2026-12-07 · Source-confirmed from the upstream repo + cross-bench data

## Question the operator asked
"Luac0re funciona con el juego digital?"

## Verdict
**SÍ — Luac0re funciona con la versión digital de Star Wars Racer Revenge**, same
behavior as the disc, for both the US (CUSA03474) and EU (CUSA03492) title.

## Source evidence (checked 2026-12-07)

1. **Upstream README (Gezine/Luac0re, main branch, archived 2026-11-09)** — direct
   quote from `Requirements`:
   > *Disc or digital version of *Star Wars Racer Revenge* USA (CUSA03474) or EU (CUSA03492) region*

   The repo owner's own documented requirements column explicitly names **both
   "disc" and "digital"** — there is no restriction to the physical medium.

2. **Additional HUD confirmation** (_logic-sunrise.com, 2026-11-18_): independent
   community bench `@master_s9` confirms Gezine's Luac0re runs on the new
   14.23 firmware — userland access only, no kernel exploit. That score is
   firmware-agnostic to the game medium: only the title ID matters.

3. **Independent third-party guide** (_iTechGuides 2026-10-30, page 8-9 of
   VGKami's PS5 compat summary_): directly names both "disc or digital"
   editions, and US CUSA03474 as well as EU CUSA03492 title IDs as accepted.

4. **Luac0re 1.1 release notes** (ONEJailbreak): projected support was
   expanded to both disc AND digital, USA CUSA03474 and EU CUSA03492 —
   meaning the digital build of both regions is first-class.

5. **Luac0re 2.2b and 2.4b release notes** specifically say:
   > *Poopsploit payload requires 12.00 or lower firmware PS5*

   Poopsploit is a specific kernel-exploit payload (kernel R/W) and is
   limited to 12.00 or lower. That does NOT affect the Luac0re userland
   entry, which is what our bench needs.

## What firmware 14.23 does allow (per the independent bench reports)

- Luac0re 2.0 JIT: **arbitrary native userland code execution
  on 14.23** — cross-verified by `@master_s9` on the 2026-11-18 14.23
  roll-out, and repeated across multiple community mentions.
- Confirmed by Gezine himself on X: *"Luac0re runs on the new 14.23
  firmware."*

## Limitations of Luac0re (for the honest contract)

- **Poopsploit is NOT available on 14.23** — Power source: "Poopsploit
  requires 12.00 or lower firmware PS5". So the kernel-RW通过 netcontrol
  path is NOT available on 14.23 via Poopsploit.
- **jitshm / JIT exploit path** is the userland path available on
  14.23. It bypasses the JIT-off WebKit stall entirely (this is the reason
  we've been studying it).
- **p2jb kernel exploit port by cheburek3000** is not yet verified on
  14.23; upstream reports of it running are 13.60 or lower and unverified
  cross-firmware to 14.23.
- **ucred/kQ refcount path** (the p2jb original) is the range-out 14.x
  path that doesn't transfer per our 14.22 kernel audit.

## Primary: what this unlocks

The WebKit lane on 14.23 is stalled at stage 6 → 7 (DLT, no JIT, DAZ). The
Luac0re JIT lane is **a second independently-verified userland** on the same
device that bypasses the 4 specific kernel fences we banked (thr_new / mmap
/ VM query / counter oracle), because:

| WebKit lane on 14.23 | Luac0re lane on 14.23 |
|---|---|
| runs in the User's Guide `WebKit.WebContent` thread | runs inside `ps2emu` (PS2 emulation) |
| kernel fences at `sys 477 mmap`, `sys 455 thr_new`, `sys 547/572/573/674/473` | does not go through any of these (it runs Lua 5.3 shellcode JIT-compiled in userland) |
| DAZ-kill on dual-precision floats reaching JS | BigUint64Array escapes via BigInt |
| 43720 Canvas UAF write only | JIT-exploit gives native userland arbitrary read/write |

## Actionable next step for our bench

The operator owns SWRR digital (confirmed). Setup path with Luac0re:

1. **Resign the save** per `remote_lua_loader/SETUP.md` — includes `resign`
   CLI; 10-15 minutes on the PC.
2. **Start Luac0re 2.4b** — the latest released ZIP.
3. **Load SWRR** → **OPTIONS → HALL OF FAME** → the Luac0re JIT exploit
   banner comes up.
4. Confirm port **9026** on the PC (this is the SAME port our Lua loader
   already uses on the browser-side bench — no port conflict).
5. Send a device-grade payload — starting with `getpid` fingerprint and
   the JIT self-test roundtrip; once confirmed, we can bank a kernel-lane
   4-fence-bypass map.

The Luac0re userland + our own kernel-side 4-fence map together gives us a
device-grade path **around** the Stage-6/Stage-7 stall that has held every
WebKit lane on 14.22/14.23. Once the userland path is confirmed with actual
kernel probes run **from Luac0re** (not from the WebKit Guide), the kernel-RW
testable surface becomes the same as 14.10's:
- sys 591/660/656/659 (the dynlib probe suite that returned `-1` on 14.10)
- the full 65-syscall audit on 14.23's kernel and sysent
- sys 624 / 625 / 626 / 643 / 676 counters to track the kernel state

## Fair-crit on limits we still have

Even once Luac0re's JIT runs arbitrary userland code:
- this is **userland**, not kernel-RW
- pushing to kernel-RW requires a kernel-exploit payload target
- the current kernel-exploit payload candidates for 14.23 either don't
  transfer (YARP2JB/kqueueex range-out 9.00-12.70) or are unverified
  (p2jb port, cheburek3000 cross-firmware to 14.23)
- Luac0re itself reports "no kernel exploit required" for the JIT lane;
  getting to kernel-RW through it still requires a separate kernel-stage
  that is firmware-specific and unproven
- userland code execution is a **precondition to kernel-RW** but does not
  guarantee it

## Final block/bank

Status bench-side:
- Luac0re 2.0 JIT on 14.23: **source-confirmed + community-tested**
- Star Wars Racer Revenge: digital confirmed acceptable (operador holds it)
- Poopsploit kernel-stage: **NOT available on 14.23** (limit is 12.00 or lower)
- p2jb kernel-stage port: **unverified on 14.23**
- eos: the kernel-RW chain bottleneck is now the kernel-stage payload once
  Luac0re userland is running

Setting up Luac0re on our bench **today** does NOT require us to have kernel-RW
to proceed with the bench; it gives us a **second userland** to drive kernel-side
probes with, which is the only remaining inline route through the 4 kernel
fences we've banked.
