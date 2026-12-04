# Benchmark comparison: ps5-14.23-security-research (tuffuserofpython) vs this bench
# Date: 2026-12-04
#
# Operator question: "Creo que esto es lo mismo que tenemos nosotros" — the
# tuffuserofpython/ps5-14.23-security-research repo (6 stars, 2 commits, Nov-2026).
#
# Verdict: SAME TARGET (PS5 14.23, WebKit 605.1.15/616.1.27.211.1) and MOSTLY
# OVERLAPPING RESULTS, but with 3-4 findings we did NOT already have. This is
# the delta:
#
# == SAME (no value added) ==
#   CVE-2026-43720 confirmed (they call it "same-type 2D reclaim 768B 21/21")
#   CVE-2026-112637 measureText UAF -> "deterministic crash" (we found the
#     same via p888/p888b with upstream fix 673f4df5f2 and measured bit-exact
#     determinism across P4/P5/P6 with 18 saves; they crashed but did not
#     distinguish the uaf from a simple null deref)
#   FontFace 192B + 312202 patched
#   FontFaceSet matchingFaces UAF dead end
#   APNG truncated zlib zeroed
#   getImageData OOB in-bounds-crop / InvalidStateError
#   DAZ-killed canvas float64 getters (pointer leak blocked)
#   768B ArrayBuffer overlay zero-at-free
#   JIT compiled out (LLInt only) -> addrof/fakeobj dead
#   WebGL / WebGPU / WebAudio / OffscreenCanvas compiled out
#   FontCascadeFonts 112640 needs Worker+OffscreenCanvas (absent)
#   MetadataTable overflow OOMs out
#   TransformStream / XML parser / EventTarget UAFs patched
#   YARR JIT backref OOB needs JIT warm (absent)
#
# == NEW to us (the value from the fetch) ==
#   [1] Luac0re 2.0 (Gezine) — ARBITRARY NATIVE USERLAND CODE EXECUTION via a
#       Lua 5.3 interpreter embedded in the PS2 emulator. Entry: Star Wars
#       Racer Revenge PS2 Classics (CUSA03474/92). JIT-exploit path bypasses
#       the non-AF_UNIX socket restriction added at 8.00. Working on 14.23.
#       This is a SECOND userland entry point on the same bench we hadn't
#       tested — a separate Lua VM with different memory-management constraints
#       from our CUSA27390 loader.
#   [2] p2jb kernel port to Luac0re (cheburek3000) — a cr_ref overflow path
#       via kqueueex that ports INTO the Luac0re userland; different from the
#       YarP2JB audit we banked (that one was Ren'Py / Arcade Spirits entry,
#       range-out 9.00-12.70). Whether the kqueueex 14.23 kernel lane opens
#       depends on the SYS-624-delta (which we already measure at 5/canonical
#       mmap and 0 for everything else) — so the kernel stage needs testing
#       on 14.23 with a p915-style 624 fingerprint, not presumed-dead.
#   [3] CVE-2026-112697 CSSStyleSheet fan-out UAF — they mark it
#       "source-confirmed; public trigger not found"; our probe p882 did
#       NOT reach this one (we tested adoptedStyleSheets only). Their listing
#       is a *new candidate* we should run.
#   [4] CVE-2026-313577 CSSFontFace::iterateClients missing runtime guard —
#       source-confirmed, not driven. Our probe p592-p594 tested 312202/
#       43720/313577-adjacent shapes; this specific entry is not in our
#       ledger.
#   [5] CVE-2026-112640 FontCascadeFonts dangling ref — "worker path absent";
#       same as ours but explicitly named as a candidate for a NON-worker
#       trigger. A source-confirmed bug we can try to trigger WITHOUT the
#       OffscreenCanvas/Worker lane.
#   [6] CVE-2026-43658 WASM ticket UAF — we already have "Wasm absent" banked,
#       no new info but confirms our reading of the build config.
#   [7] CVE-2026-43715 FontFaceSet matchingFaces — they reached the same
#       dead-end we did ("assert-only / no reclaim"), so no new value.
#   [8] "Firmware 17 November 2026" — their 14.23 PUP build date is Nov-17.
#       That is LATER than our Sep-2026 firmware install. The PUP built Nov-17
#       implies the 14.23 binary was COMPILED Sep but RELEASED Nov-17; the
#       release date being later doesn't change the compiled artifacts
#       (web kernel is WebKit 605.1.15 same as ours), so no new syscall surface
#       in the interim. Confirms that 14.23's binary is the same as ours.
#
# == ACTIONABLE DELTA (priority order) ==
#   1. Luac0re 2.0 userland entry — try a second Lua VM path on Star Wars
#      Racer Revenge, possibly bypassing the fresh-mmap 477 fence via a
#      different runtime. Risk: the userland path is the same kernel, so
#      fence likely applies; but worth a test given the 8-boot determinism
#      of the kill is a property of our loader's memory.library, and a
#      different runtime (Luac0re) might have its own mmap wrapper that
#      behaves differently on the fresh mmap case.
#   2. CVE-2026-112697 CSSStyleSheet fan-out UAF — our bench has the API
#      (p882 verified adoptedStyleSheets/insertRule clean) but we never ran
#      the specific fan-out reentry trigger. A short probe can test whether
#      the same trigger the public advisory names can be reproduced on
#      14.23 (the patch for 112697 landed post-2.54.3; our build is pre-
#      2.54.3). This is a REAL untested candidate.
#   3. CVE-2026-112640 FontCascadeFonts — a non-worker trigger candidate we
#      haven't tried.
#   4. CVE-2026-313577 iterateClients missing guard — could be driven via
#      the FontFace family we already have live in the p599 bench.
#
# == What this comparison tells us about the GOAL ==
# The tuffuserofpython bench is a faithful reader of the SAME blockers (leak
# absent, JIT off, DAZ-kill, etc) and reaches the same conclusion about
# kernel-rw being BLOCKED on 14.23 without material external. Nothing in it
# contradicts our banked fences. What it DOES bring is: (a) Luac0re as a
# second userland entry point we had not tested; (b) 4 untested WebKit CVE
# candidates (112697, 112640, 313577, 43715) that our bench had not
# independently driven; (c) an explicit reminder that the kernel stage has
# not been independently driven on the Luac0re path — that is the kernel-rw
# opening worth pursuing FIRST if a second userland exists on 14.23.
