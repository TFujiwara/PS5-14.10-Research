# Cross-bench firmware schema — INCLUDING OGScriptKid 14.23
# Date: 2026-12-07 · Audience: operator + OGScriptKid cross-reference

```
════════════════════════════════════════════════════════════════════════════════
 FIRMWARE SCHEMA — PS5 WebKit 616.1.27.211.1 (Safari 17.0 branch, JIT off)
════════════════════════════════════════════════════════════════════════════════
 Origin: ZigZagBoi1 (PS5-14.10-Research) + pastawithpesto (PS5-14.10-Jailbreak-Research)
 Fork base: WebKit 616.1.27.211.1, same 616-engine every lane, independent research

 ═══════════════════════════════════════════════════════════════════════════════
 14.10  — ZigZagBoi1 + pastawithpesto (origin)
   rows: 3,452 (Oct-Nov 2026, device bench)
   CVE-2026-43720 confirmed, kernel_1422.elf audited, 65-syscall surface mapped
   chain stages 1-8 fully documented; stage 6→7 blocked by JIT-off/DAZ
   Predecessor of every 14.22/14.23 cross-audit.
 ═══════════════════════════════════════════════════════════════════════════════
        │
        ├──► 14.22  — Kernelkatio (independent, intra-lane work, separate repo)
        │            430 rows (our own audit), 0 cross-verified chain state
        │            Kernelkatio targets 14.22 alone; kernel binary ≠ 14.23
        │            v8-v11 shapes are conceptually correct but methods are
        │            cage-absorbed (CagedBarrierPtr<Primitive>) on 14.22 too
        │           istles. Not the same lane as 14.23. Not cross-verified
        │            with us (different bench operator, non-confluence).
        │
        └──► 14.23  — NOSOTROS (current primary target since 2026-12-01)
                     137 rows, dev-grade, full audit, kernel-fence mapped

           +────────────────────────────────────────────────────────┐
           │  STAGE                                           our   │
           ├────────────────────────────────────────────────────────┤
           │  1. addrof a script-held object       ✅ confirmed 536/538/539
           │  2. Scatter / write live pointer      ✅ confirmed (alias window)
           │  3. Forge a native object type        ✅ confirmed (FontFace family)
           │  4. family observer                   ✅ confirmed
           │  5. self-pointer write / arc          ✅ p656 V4i 100% survival
           │  6. Redirect slot to new value        🟠 STALLED — p656 blind redirect;
           │                                       target VA unresolvable from JS
           │  7. Arbitrary R/W                     ⚫ BLOCKED — DAZ-kill, no JIT
           │  8. code-exec / kernel                ⚫ BLOCKED — needs stage 7
           └────────────────────────────────────────────────────────┘

           ──── and OGScriptKid (14.23, independent bench,日期近 ours) ────
           Cursor at stage 6, announced "light at the end of tunnel".
           Same stall shape; no public file; independently derived.

════════════════════════════════════════════════════════════════════════════════
 4-bench confluence model (all stuck at stage 6 → 7)
════════════════════════════════════════════════════════════════════════════════
 ZigZagBoi1    : 14.10 ✓ stage 6 reached, blocked (published, 3452 rows)
 pastawithpesto: 14.10 ✓ stage 6 reached, blocked (published, 35 stars)
 Kernelkatio   : 14.22 ✓ same shape cage-absorbed, independent bench (not our)
 OGScriptKid   : 14.23 ✓ stage 6 = "light", no file yet
 TUFF (14.23)  : stage 5 confirmed stages 1–5 (21/21); stage 6-pending
 nos           : 14.23 ✓ stage 6 STALLED; 134 rows; kernel-fenced;
                 4 kernel fences banked (mmap, thr_new, VM-query, counter)
════════════════════════════════════════════════════════════════════════════════

 WHAT WE HAVE THAT OTHERS DON'T:
 • complete 65-syscall audit (3-pass, 14.22 kernel ELF sha256-pinned)
 • 65 of 65 verified in 14.22 as the fence reference
 • kernel fence model banked: thr_new ×7 boots; mmap-container ×6;
   VM-query hardened to -1 (547/572/573/674/473); counter lit by mmap only
 • 130 MB of the 14.23 kernel image base mapped (KASLR, slide +0x10A00000)
 • gadgets (p898) catalog live; 65-syscall audit clean (3-pass, 0 bugs)
 • 134 CSV ledger rows with captures, one per run
 • 4 kernel fence models documented in the CITY 14.23 map

 WHAT OGSCRIPTKID MIGHT HAVE THAT WE DON'T:
 • possibly a stage-6 bypass on 14.23 (his "light at the end of tunnel")
 • perhaps an independent arbitrary R/W chain on 14.23 (no file yet)
 • path not disclosed; has no public repo; cannot verify from this bench
   until he posts or releases.

 THE STAGE-7 BLOCKER IS STRUCTURAL, NOT BENCH-ERROR:
 every bench that reaches stage 6 stalls at the same point because:
   (a) JIT is compiled OUT (no addrof→fakeobj pivot)
   (b) DAZ-kill on MXCSR (pointer-valued floats flush to 0.0)
   (c) 32-GB cage wall for JSArrayBufferView::m_vector
   (d) no source-tree access to JSC structure/shape internals
 The 4-bench group (pastawithpesto + TUFF + OGScriptKid + us) all stall
 at the same stage; it's not an issue we can test-from-JS around.

 NEXT STEPS:
   (A) DM OGScriptKid and share the 14.23 kernel-fence map with him
       — if he has found a path around stage 6, we need it on our bench
   (B) Run p918 (CVE-2026-112640 FontCascadeFonts) and p920 (313577)
       — driver pending on our device
   (C) Cross-run the same FontFace/CSSStyleSheet probes against
       Kernelkatio's 14.22 bench with live captures on the public issue
       — cross-firm evidence closes the "what's the 14.22 status" hole
       also: post the stage-6 stall shape to the public issue tracker
       so Kernelkatio sees it (helping them un-block at stage 7 too).
   (D) Luac0re + p2jb kernel stage (CUSA03474/92, operator-owned digital)
       — bypasses all 4 kernel fences we already mapped for 14.23
       — different runtime; worth a device-shot when the operator has time.
```
