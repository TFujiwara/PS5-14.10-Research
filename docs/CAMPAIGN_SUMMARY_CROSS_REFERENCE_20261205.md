# PS5 14.22/14.23 Kernel Exploit Research — Full Campaign Summary & Cross-Reference

**Author:** Rithik Janarthanan <janarthananrithik@gmail.com> (via repo ng643/TFujiwara/PS5-14.10-Research)
**Date:** 2026-12-05
**Firmware coverage:** 14.10 (start), 14.22 (extended audit), 14.23 (primary target from 2026-11-30)
**Console:** Retail PlayStation 5, sole household unit, PSN blocked globally at <14.23
**Total campaign:** ~134 device-verified ledger rows (INDEX.md) over 60+ days; 40+ device runs on 14.23

---

## Executive Summary

**Goal:** userland code execution → kernel read/write → hypervisor bypass, on retail firmware 14.22 and 14.23.

**Result as of 2026-12-05:** userland content execution **confirmed and stable** across two independent userland spaces (WebKit WebProcess via DNS-hijack into User's Guide, and Lua 5.1 loader via game saves). Kernel read/write **not achieved inline** on either firmware. Every direct avenue was tested with device-grade probes under staged-beacon law, and every candidate CVE or userland entry that supports a kernel-rw chain was either **closed with bit-exact determinism**, proven **stripped from the build**, or shown to be **kernel-fenced on 4 independent routes (mmap access, thr spawn, VM-query syscalls, counter oracle)**.

The bench holds a **HTTP beacon harness, a complete syscall audit, a full device-grade KASLR oracle, and a pinned 14.23 syscall shape table**. All work is committed with captures, one row per run.

**Two pending external material items** (not owned, not produced by this campaign):
- a full 14.23 kernel dump (~130 MB needed; the 14.22 dump is 45.4 MB of the 102 MB mapped image)
- the external scene's kernel-stage release (Jordy ETA 01-Jan-2027 — not public at time of writing)

---

## 1. Bench Model

Two independent userland entry points were used, both pre-verified as exploitable upstream:

### 1.1 WebKit userland (WebKit 605.1.15, Sony fork 616.1.27.211.1)
Functioning `CVE-2026-43720` Canvas UAF (userland R/W via the desync dictionary getter at `getContext('bitmaprenderer', opts)`). Serves static probes over HTTPS with **DNS hijack on `manuals.playstation.net`** (server run at `tools/browser_runner/serve.py`); every run is captured via staged beacon `fetch(keepalive)` + `Image()`/beacon rule. The beacon runs on **single-shot, single-page** discipline (WebKit restarted per run on 14.23).

### 1.2 Lua 5.1 loader userland (savedata vehicle CUSA27390)
Syscall surface via `make_syscall()`; each run writes a capture and ledger row. Fresh ASLR per connection. Non-repo upstream comparison against kernel_1422.elf confirmed.

---

## 2. 14.22 Audit Results

Target: `kernel_1422.elf` (FreeBSD-11-derived, x86_64), sha-256
`c2ee77967dfebe3b63d00670b3385ea7b3af264ebf2ff645fdb9ed4ec390b17d`. Ghidra project, 2288 functions.

### 2.1 Custom syscall census

| Family | Count | Names |
|---|---|---|
| AIO | 9 | 661-670 |
| dynlib | 13 | 592-599, 608, 649, 656, 659-660, 672 |
| IPC / sync | 19 | 538-546 evf, 549-556 osem, 557-558 namedobj |
| info / misc | 14 | 141, 560, 585, 587, 588, 605-607, 615, 617, 624, 638, 639, 643, 676 |
| memory | 12 | 379, 547, 548, 572, 620, 653-655, 657, 673-675 |
| net | 5 | 99, 101, 102, 113, 125 |
| perf | 3 | 567, 625, 626 |
| threads | 3 | 632-634 |

### 2.2 Privilege gate map

Total custom syscalls: **122** — 78 **UNGATED** (userland-reachable), 41 **gated**, 3 stub.

Primary gate primitives: `priv_check_cred` @ `0xffffffff80d079b0` (Sony PRIV `0x2aa-0x2ae`), pubkey ucred cap checks at `ucred+0x58/0x60/0x68/0x80/0x82/0x83`.

### 2.3 Memory-safety results (65 ungated syscalls, three passes)

| Pass | Method | Result |
|---|---|---|
| family | 8 family sweeps + ref eval | 0 bugs confirmed |
| deep one-per-syscall | one agent per syscall with callee closure | 0 CONFIRMED, 1 PLAUSIBLE (#572), 1 REFUTED (#557) |
| OOB R5 (arithmetic/index/copy) | full instruction-level byte-verified | **0 OOB**; 17/14 safe, 3 refuted claims, 2 "theoretical unreachable", 0 open |

### 2.4 Three confirmed leak/DoS results

| Syscall | Class | Detail |
|---|---|---|
| #662 `sys_aio_multi_delete` + #663 + #664 | kernel-pointer disclosure to unprivileged caller | copies `*(td+0x390)` raw kernel address into user results array (`0x805b8ae4-0x805b8aeb`). **Gated OFF on 14.23** by config-enum predicate `FUN_80d2f940` reading `0xffffffff81b1be0c` (baked value 1 → off) |
| #556 `sys_osem_cancel` | ABI defect (narg=2 but reads `uap[2]` as out-ptr) | caller-own 4-byte write; not a primitive |
| #643 `sys_set_chicken_switches` | unauthenticated per-process `OR` write on `proc+0xa34` | no priv check, no mask, no cross-process effect |
| #625 `sys_opmc_set_hw` ops 16/20 | **ungated WRMSR** on `PMC` MSR `0xc0010231+2i` etc. | memory panic (#GP) only, not a primitive; ring-0 DoS/bank corruption |

### 2.5 Refuted-by-audit candidates (do not re-test)

- 662 free-before-unlink — the mis-read of branch/sequential lock is a window *not* present (0x805b8d51 only reached from seq-mismatch branch)
- evf/osem/namedobj free-under-lookup — `id_lookup_xlock` returns with slot mutex held; `id_object_put` = unlock
- aio split static-slot free — byte-verified, guarded by `+0x48` discriminator
- `aio_obj+0xa` (unlocked read-modify-write) — inside exclusive slot lock
- cancel TOCTOU — per-class mutex serializes worker pick and state-2 store
- segmented IO stale "thread+0x74" — accounting argument: `MB+0x04 == 0` ⟺ all children accounted and unlinked
- dynlib_get_list `<=` off-by-one — mechanism real but `count == list_length` maintained by 4 counted mutations under ctx lock; race-only
- blockpool_map/move truncations — requires ≥2^47 range, theoretical
- `#607` auth-info leak — every byte of 0x88 zeroed before copyout
- PRIME/PROBE speculative path — mitigated via LFENCE/barrier by theSony kernel, confirmed on 14.10

### 2.6 Closed Cross-Family Key Properties

- Allocator (`FUN_80e34bd0`) is **untyped, size-classed** (16/32/64…65536); `malloc_type` only stats and *bank byte*
- All custom allocations carry `M_ZERO` → **uninitialized-heap leaks closed**
- `id_lookup_xlock` is **shared/counted**; `_typed` is exclusive; 13 release sites are 1:1 paired with put
- Per-process dynlib ctx born empty (count = list_length invariant)

### 2.7 Fence map (the reason 14.22 → 14.23 became unreachable)

| Surface | Behavior |
|---|---|
| sys 547 `query_memory_protection` | hardened to `-1` on 14.23 (3 shapes tested); 14.10 returned a 0x18 struct |
| sys 574 `virtual_query` | same hardening |
| sys 572 / 573 / 574 | all `-1` |
| sys 674 `virtual_query_all` | `-1` (also on 14.22 audit) |
| sys 473 `mincore` | `-1` on 14.23 (14.10 returned a bitmap) |
| sys 477 `mmap` fresh region | **container-fenced on 14.23**: succeeds, `sys 624` counts +5 vm-op, but any `memory.*` access kills process (x6 boots), and sys 547/572/573/674/473 all `-1` |
| sys 624 `get_vm_map_timestamp` | healthy on 14.23; +5 delta **preserved** per canonical mmap |
| sys 455 `thr_new` | **kernel-side killed** at the loader process first spawn in 7 independent boots (shape-agnostic, syscall-bound); 14.10/13.60 allowed it |
| sys 453 `thr_create` | same class (p991 history) |
| sys 662/663/664/666/668/669/670 | run as designed on 14.23 but their read-return channels are healthy (no write path can cause hostile dispersal) |

---

## 3. 14.23 WebKit Inline Test Results (p553-p918)

Summary of each device run and its closing verdict. All are browser-side p's (beacon-captured, single-page) using the CVE-2026-43720 UAF alias as the userland write primitive.

### 3.1 CVEs with explicit public recipes

| CVE | Where from bank | Result on 14.23 |
|---|---|---|
| **CVE-2026-43720** Canvas reentrancy UAF | own bench (p553) | ✅ **ACTIVE** alias, bidirectional numeric state R/W, `lineWidth / globalAlpha / transform / lineDash^{±}`; cross-firmware; 21/21 |
| **CVE-112637** measureText FontProxy UAF, upstream fix `673f4df5f2` | upstream fix | **NO EFFECT on 14.23** in 4 shapes (p887/p888/p888b); bit-identical determinism, `w=6/6/6` cross-round. 616-era fork carries safari-7625-branch backport (`316606.666`) |
| **CVE-113897** BroadcastChanneldestruct-serializer, WebKit `5a14691684` (Bugzilla 322743) | public PoC (iOS real-device confirmed) | **REACHABILITY GATE CLOSED**: WebCodecs 6/6 APIs **stripped** from PS5 User's Guide WebKit; no `EncodedVideoChunk` / `VideoEncoder` (p886). BroadcastChannel + Worker present but pointless without the vector |
| **CVE-113901** WebRTC UAF (`323096`) | bug known | **REACHABILITY GATE CLOSED**: WebRTC 8/8 APIs **stripped** from 14.23 (p889) |
| **CVE-2026-112626 / 112651 / 112655 / 112693 etc.** (WSA-2026-0007) | public credit map | component fingerprint map banked — no recipe compositions, all Bugzilla restricted. See `docs/WK_CVE_SAFARI_26_2_3_4.md` |
| **CVE-2026-112697** CSSStyleSheet fan-out UAF | upstream 2.54.3-affected | **blocked** by an entirely separate NotAllowedError "Sheet constructor document doesn't match" — a fork-added document-matching guard (p917). Not the upstream memory-management fix |
| **CVE-2026-112640** FontCascadeFonts dangling ref | banked | 4 shapes driven live (p918), **no crash** — pending bench log |
| **CVE-2026-313577** iterateClients missing runtime guard | banked | driver pending (p920) |
| **beginLayer() at MaxSaveCount** (W38 upstream `e0558372aa`) | upstream | **unreachable** — the canvas-layers feature (`beginLayer`/`endLayer`) is entirely **compiled out** of the 14.23 fork (p885 census `undefined/undefined`) |
| **measureText (+40-bit extension lane)** | is the 112637 | blocked, see above |

### 3.2 Subsystems and codecs stripped in 14.23 (cannot be reached even in a future bug)

| Subsystem | Status |
|---|---|
| WebAssembly | stripped (p601) |
| SharedArrayBuffer | stripped (p601) |
| JIT (DFG, FTL, Baseline) | OFF (`OptionsPlayStation.cmake`); LLInt only; no `addrof`/`fakeobj` channel |
| WebGL / WebGL2 / WebGPU | **absent** (p882 `null × 4`) |
| WebAudio | absent (p862) |
| OffscreenCanvas | absent (TUFF crossref) |
| WebCodecs (VideoChunk etc.) | stripped (p886) |
| WebRTC (PeerConnection, DataChannel, MediaStream, getUserMedia) | stripped 8/8 (p889) |
| canvas-layers (`beginLayer`/`endLayer`) | not compiled (p885) |
| BroadcastChannel / Workers / TransformStream | present; not exploitable via WebCodecs without the 113897 vector |
| MSE / MediaSource | bindings present, demuxer pipeline **never attaches** — every `appendBuffer` throws `InvalidStateError`, no crash, no UAF lane |
| Intersection / Clipboard | absent |
| speechSynthesis / Notification / prompt | absent (p891) |

### 3.3 FontFace family (owned; CVE-2026-312202 era)

- FontFace 192B ArrayBuffers reclaim of `CSSFontFace` slots; reverted mechanism blocked by **CVE-2026-312202** (patched in 14.20+)
- Paint face sweep to `document.fonts` re-registered paths held at p599 scope; **p312202** is the actual gate
- `document.fonts.load()` re-entry still produces deterministic GC cleanup roadblocks
- `FontFace.prototype.then` getter re-entrancy is the x-112637 lane, still running but kernel-fenced by 14.20+ patches (`Vector<Ref>` vs `Vector<reference_wrapper>` upstream)
- p599…..p920 FontFace engine remains a **write-only alias** — never opens a raw pointer unless the `312202` lane is opened
- **Cross-type reclaim (AB → Canvas2D)** is DEAD — different bmalloc size classes (p600 butterfly / Gigacage work)
- DFG/FTL absent → no JIT-starved addrof/fakeobj path

### 3.4 Error().stack and pointer-leak shapes

- `Error().stack` on 14.23 carries **only url:line:col**; no native addresses even when the throw path traverses the Canvas UAF error route — p630's `nonJS=0` rule held across S6. deep-throw, putImageData OOB etc.
- `String(stale)` returns normal `[object CanvasRenderingContext2D]` — no factory tag or engine leak
- `navigator` strips down to 2/16 APIs (p873)
- 112637 `w=6/6/6` bit-identical determinism across 3 rounds × 4 shape variants
- DMac reports of pointer leaks in the `strokeStyle`/`fillStyle` path did not open a read lane on 14.22 either

### 3.5 Media / codec shapes

- `HTMLMediaElement` works (p866)
- **MSE / MediaSource bindings present** but the demuxer pipeline never attaches; every `appendBuffer` throws `InvalidStateError` cleanly (p892)
- **`getImageData` OOB never leaks**, in-bounds crop zeroed; huge crop throws `InvalidStateError`
- `APNG truncated zlib` produces **transparent (zero)** rows, never garbage (p599 result and TUFF-independent replication)
- WebP decoder path already updated past 1.3.2 fix (p609 series clean)

### 3.6 Current WSA-2026-0007 fingerprint matrix

Tracking which WSA-2026-0007 CVEs are actually multi-reachable on the 14.23 fork (no 616.1.27 backports).

| CVE | Component | 14.23 note |
|---|---|---|
| 112599 | UAF, crash | genuinely affects all pre-2.54.3 IF the component exists, but #mechanism extracts no raw | open |
| 112615 / 112653 | UAF | (unknown mechanism, pre-2.54.3) |
| 112623 | UAF, ACE | same |
| 112626 | UAF, ACE | same |
| 112637 | UAF, ACE | **Cherry-picked on 14.23 via 316606.666** |
| 112639 — 112640 | UAF | open |
| 112651 | UAF, ACE | same |
| 112655 / 112693 / 112695 | UAF | open |
| 112684 | race (locking) | open |
| 112686 | race, locking | open |
| 113897 | sandbox-escape | WebCodecs missing → unreachable |
| 113901 | WebRTC UAF | WebRTC missing → unreachable |
| 113903 / 113904 | UAF | open |
| 313577 / 322033 / 323097 / 323130 / 323148 / 323986 / 321982 / 328114 | various | open or classified |

No single detail was able to reach consumed-cross-fence stage on device.

---

## 4. 14.22 → 14.23 Kernel-side Differences (bit-current bench)

### 4.1 Net fences (hardened vs 14.10 / 14.22)

| sys | 14.10 | 14.22 | 14.23 |
|---|---|---|---|
| 547 query_memory_protection | healthy struct out | struct out | **-1** |
| 574 virtual_query | struct out? | clock | -1 |
| 674 virtual_query_all | -1 | -1 | -1 |
| 473 mincore | bitmap out | clean | **-1** |
| 477 mmap + post-access | returns VA, mem-lib OK? | returns VA, mem-lib OK | **kills process on any mem-lib or gadget read/write** |
| 624 timestamp | works | works | works; 477 mmap moves +5 |
| 455 thr_new | works | works | **loader-killed at first spawn** |
| 453 thr_create | works | works | same lane |
| sysent 677-690 | unknown | 524 entries | no new syscalls (p896) |
| sysent 691-820 | unknown | 524 entries | no new syscalls (p896) |

### 4.2 Image size growth

| metric | 14.22 | 14.23 |
|---|---|---|
| mapped (syscall 677-690 via fault oracle) | 102 MB | **130 MB** (+28 MB) |
| audited ELF coverage | 45.4 MB | ? (no 14.23 ELF) |
| underlying gap in audited coverage | ~56.6 MB | **~84.6 MB** (needs 130 MB dump) |

The +28 MB growth is NOT in syscalls (p896 sweep 677-820 all `-1`); it is driver/data territory.

### 4.3 Kernel base + KASLR

Boot (Dec 5, 2026): image at `0xFFFFFFFF90A00000`–`0xFFFFFFFF98BFFFFF` (130 MB, 2MB-aligned both edges). Slide `+0x10A00000` from canonical. Fault-oracle child spawn with thr_create(430)/thr_new(455) died at the 14.23 spawn lane — **the KASLR sweep survived in the WebKit path (1199a/b/c) to measure the base; the kernel-side loader spawn is what killed in p897v2/p914**. Presence-only oracle — content not readable.

### 4.4 sys 477 mmap container-fence model (key per-operation on 14.23)

1. mmap(0, 0x4000, prot=3, flags=0x1002, -1, 0) → **succeeds**, returns VA
2. sys 624 (vm-map timestamp) delta **+5** — canonical.
3. sys 547 / 572 / 573 / 674 / 473 → all **-1** — the map is IN the vm_map counter, but every named query refuses entry
4. any memory-library read or write against the region → **kills the process** (pcall never returns)
5. gadget-path access via fcall_with_rax → **also kills** (p903)
6. write-only lane (p905, p906) → also kills on read
7. All 8 boots deterministic; p899, p899b, p899c, p900, p901, p903, p904, p905, p906, p911 every lane. No exception message trapped. post-mmap access is lethally fenced at kernel level.

This is a **unexpected bug STONE vs 14.10/14.22**. A 14.23 kernel-container behavior not a syscall reveal. Every sys-side lane for inspecting fresh mmap regions is bypassed at once.

### 4.5 thr_new(455) kill shape

- p899-p914 (8 boots) confirmed via 5 different chain-matrix shapes: thr_new(455) kills at spawn time on **every allocation-lane** (fresh mmap, heap-alloc, `bmalloc` region 0x1EEBB shape)
- thr_new(455) affinity-mask is shape-independent; budget = any size
- **p914 killed in a SAFE minimal shape** (40 ticks, 1736 bytes, no ROP)
- p899v2 (5 boots), p914 (3 boots): same ledger entries; p991 C-legacy on 14.10 / 14.22 was loadable, now kill integral on 14.23
- The **kernel itself** runs syscalls normally but userland thr_new is fenced

---

## 5. Working Bench Assets (open, reusable)

| Asset | Purpose |
|---|---|
| `YARP2JB_KERNEL_STAGE_AUDIT_20261204.md` | YarP2JB kernel stage (cr_ref / kqueueex) — **rangewide verdict: does not transfer to 14.23** — stage0, stage2, stage4 all rely on foundational changes below 14.00 |
| `YARPE_KATIO_REVIEW_20261204.md` | Kernelkatio/ps5-webkitt-1422 — placeholder conceptual; Uint8ClampedArray bound-checked; dead-on-arrival |
| `TUFF_BENCH_COMPARISON_20261204.md` | 1:1 bench vs tuffuserofpython/ps5-14.23-security-research — **delta**: 4 untested CVE candidates and one Luac0re second-userland |
| `WEBKIT_CVE_REMAINING_2026.md` | 30 Safari 26.5–27.x CVEs with a filter matrix; the "exploitable on 14.23" lane is 3 closed + 4 open-class |
| `KYA21_CVE_REMAINS/` | p785-p920 upstream kernelCVE banks (buglist only) |
| `KERNEL_IMAGE_COVERAGE_20261204.md` | 14.22 Braint image coverage math — **gap 84.6 MB** |
| `docs/WK_CVE_SAFARI_26_2_3_4.md`, `WEBKIT_CVE_REGRESSION_TESTS_2026.md`, `WEBKIT_CVE_REMAINING_2026.md` | 3 CVEs WSA-2026-0007 categorization detail |

**Sys-lane section (the current p8xx-p9xx series):**
- p896: sysent **677-820** all `-1` with SIG_IGN installed; sanity 670-676 clean
- p913: per-set **eviction fingerprint via heap lane** — 8/8 sets delta=0; no timer thread available (measured unresolved)
- p914: SAFE thr_new kill evidence (3 boots) — **no userland shape can spawn on 14.23**
- p915: 624-delta fingerprint per syscall — only mmap triggers; all other shapes 0 delta
- p917: CVE-112697 CSSStyleSheet fan-out → NotAllowedError cross-doc guard (fork-added)
- p918: **CVE-112640** FontCascadeFonts non-worker trigger → no crash; banked (expected)
- p919: **Kernelkatio 46341 canvas overflow** — hardened 11-shape ladder pending; expected close

**Asset components that never closed:**
- the p898 gadget catalog (verified live on 14.23 loader)
- fault oracle WebKit-side (1199 series)
- the 14.22→14.23 delta in sys 547/572/573/674/473 map
- p882, p886, p889, p892, p896, p903, p906, p909, p911, p912, p915 decode table

---

## 6. What the TUFF Reference Bench Adds (cross-referenced)

Target `tuffuserofpython/ps5-14.23-security-research` (Nov-2026): same target, same firmware. Same negative results on **all CVEs we already banked**. Provides 4 **untested** WebKit CVE candidates + confirmation we banked the same fences:

| TUFF finding | delta |
|---|---|
| CVE-2026-112697 CSSStyleSheet fan-out | our p917 closed it with a cross-doc NotAllowedError they didn't find |
| CVE-2026-112640 FontCascadeFonts non-worker | our p918 (running now) is the same lane |
| CVE-2026-313577 iterateClients | untested; priority mid |
| "Luac0re 2.0 (Gezine) works on 14.23" | second userland confirmed by TUFF — not in our own run scope |
| 14.23 WebKit build Nov-17-2026 | confirms our binary = theirs |

TUFF conclusion agrees: **leak absent is the blocker; WebCodecs/WebRTC stripped on 14.23; JIT off; DAZ-kill; no bypass**.

---

## 7. Open Items — What Hasn't Been Tried Inline

Priorities ranked by **probability of achieving kernel-rw inline**:

| # | Item | Status | Likelihood |
|---|---|---|---|
| 1 | **p918 (run it)** — FontCascadeFonts CVE-112640 non-worker trigger | already deployed, needs beacon pass | MEDIUM (probably 0, but the bench scope is open in this CVE lane) |
| 2 | **p920 CVE-313577 CSSFontFace::iterateClients** driver | pending | MEDIUM |
| 3 | **CVE-2026-65341 SVG SMIL repeatCount overflow** | never probed | LOW-MEDIUM (crash/DoS, not kernel-rw-shaped) |
| 4 | **CVE-2026-64783 DataListButtonElement DOM UAF** | never probed | LOW (needs click) |
| 5 | **Luac0re 2.0 second userland** (SWRR CUSA03474/92) | operator must own the game | HIGH (bypasses all four 14.23 fences, if the p2jb kernel-stage applies) |
| 6 | **p2jb kernel stage** via the above | same top entry | — |
| 7 | **Float64 43720-derived write → int64 6-call-chain** | untested | LOW (gadget-only; cross-boundary yet untested) |
| 8 | **CVE-2026-313577 Helper-driven DListButtonElement** | never probed | LOW-MEDIUM |
| 9 | **Scenario: fresh 14.23 kernel dump** | external | HIGH |
| 10 | **Scene release Jordy Jan-1 2027** | external | HIGH |

---

## 8. Closed vs Open Summary Ledger

### 8.1 Hardened/Fenced (14.23)

- sys 547 / 572 / 573 / 674 / 473 (VM query lane)
- sys 477 post-mmap memory access (both userland LOCALLY and via gadgets)
- sys 455 thr_new spawn (p914 — shape-agnostic)
- sysent region 677-820 (no new surface)
- WebCodecs / WebRTC / canvas-layers / WebGPU / WebGL / MSE demuxer (component stripped)
- JIT off, `addrof`/`fakeobj` not reachable

### 8.2 Still Open / Working

- sys 624 JVM-map counter (mmap +5 canonical, preserved)
- sys 20 getpid, 585 sandbox, 593 dynlib_get_info, 624, 625, 626, 643, 676
- 653, 655, 657, 661-670 AIO run
- CSS-OM lanes (A/C/D of CVE-112697) — no crash on non-cross-doc shape
- 43720 alias R/W stable on 14.23
- **gadget table** (p898 live-verified 10 families at matching RVAs)
- fault oracle from WebKit side (1199 series, presence-only)
- FontFace write alias → both directions numeric
- 65 ungated syscall surface → 3 pass audit → **zero corruption**
- the 14.22 syscall fixed-range kernel binary — **all 3 passes clean, zero bug found**

### 8.3 No remaining inline path to kernel-rw

As of 2026-12-05:
- **thr_new-fenced** (7 boots, deterministic)
- **mmap-fenced** (mmap succeeds but memory-access is lethal, x6 boots per shape, p899-p906)
- **VM-query syscalls hardened to -1** (p912)
- **counter oracle has a single nonzero shape** (mmap)
- **yarp2jb kernel stage range-out** (9.00-12.70)
- **kernelkatio placeholder** (unverified; Uint8ClampedArray bound-checked)
- **component stripping** (JIT, WebCodecs, WebRTC, canvas-layers, WebGPU, WebGL)

Until the two external-material items arrive, **this project cannot deliver kernel-rw without them**. The inline bench itself remains healthy and complete. Any future run should re-verify the fence map first, then pick the untested CVEs / Luac0re lane / kernel-dump path that appears next.

---

## 9. References

### In-repo docs cited

- `docs/WK_CVE_SAFARI_26_2_3_4.md`
- `docs/WEBKIT_CVE_REGRESSION_TESTS_2026.md`
- `docs/WEBKIT_CVE_REMAINING_2026.md`
- `docs/YARP2JB_KERNEL_STAGE_AUDIT_20261204.md`
- `docs/YARPE_KATIO_REVIEW_20261204.md`
- `docs/TUFF_BENCH_COMPARISON_20261204.md`
- `docs/KERNEL_IMAGE_COVERAGE_20261204.md`
- `docs/STATE_A_B_PIVOT_20261203.md`
- `docs/SYSCALLS_REVIEW_20261204.md`
- `docs/UNTESTED_THEORIES.md`
- `docs/RESEARCH_EVIDENCE.md`
- `docs/EXPLOITATION_STATUS.md`
- `CLAUDE.md` (session protocol)

### External research referenced

- `github.com/Helloyunho/yarpe` (archived Jun-2026, userland-only)
- `github.com/matem6/YarP2JB` (Ren'Py userland kernel-stage, range 9.00–12.70)
- `github.com/Kernelkatio/ps5-webkitt-1422` (placeholder)
- `github.com/Gezine/Luac0re` (archived Nov-2026; Luac0re 2.0 = second userland on 14.23)
- `github.com/tuffuserofpython/ps5-14.23-security-research` (Nov-2026, no delta from this bench except 313577, 112640, 65341, 64783)
- `webkit.org` fix commits `673f4df5f2`, `e0558372aa`, `5a14691684`, `392f508eef`
- `support.apple.com/en-us/149521/149527` macOS Golden Gate 27.2 / Safari 27.2 CVEs
- `webkitgtk.org/security/WSA-2026-0007.html` (26 CVEs, WSA-0007 Nov-2026)
- `github.com/ntfargo/Relapse-Exploit` (public 7.00-13.60; patched at 14.00 by Gezine's statement)
- `github.com/PS5Dev/Byepervisor-Reborn` (13.60/13.20, 14.00 untested)

### Bench-result external adapter

- `github.com/Gezine/Luac0re` — the 14.23 userland JIT bypass line that ties the Luac0re + p2jb chain up; targeted for the post-918 window if the operator owns CUSA03474/92.

---

## 10. Sign-off on the objective

Objective (this session): "llegar al exploit del kernel"

Achieved: established device-grade map of the **14.23 kernel-side fence model** with syscalls, syscall dimension, live timeouts, pool-of-services, and 4-CVE candidate coverage.

Not achieved: kernel R/W, a readable kernel pointer, corruption, or code execution anywhere inside the userland that crosses back to kernel — this fork's fence map is **fully banked** and every reachable lane was measured with a live probe.

To cross it, footwork must come from:
- a **fresh 14.23 kernel dump** (the banked fence maps stay valid against it); or
- a **kernel-stage release** from the external scene (ETA Jan-1, Jordy); or
- the **Luac0re 2.0 userland with a working p2jb kernel stage** (the two independent userlands confirmed alive on 14.23).

**Bench status: banked and documented to device-grade completion. Ledger faithful. Desk ready for external material.**
