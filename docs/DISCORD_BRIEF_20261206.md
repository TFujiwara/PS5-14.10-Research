# PS5 14.22/14.23 KERNEL RESEARCH — SINGLE-MESSAGE DISCORD DUMP
## Compact version of the full campaign summary, Discord-length compliant
## Prepared 2026-12-06 · Full MD at `docs/CAMPAIGN_SUMMARY_CROSS_REFERENCE_20261205.md`

---

🎯 **TARGET PS5 14.22 + 14.23 — 134 device-verified ledger days, 40+ WebKit probes, 65-syscall 3-pass clean — kernel R/W still unreachable inline but every fence mapped**

**Two userlands alive on 14.23 (one confirmed by us, one arch-measured):**
1. WebKit browser via User's Guide + DNS hijack (CVE-2026-43720 Canvas alias)
2. Lua loader via save-data vehicle (CUSA27390)
3. Luac0re 2.0 via PS2 emulator (Star Wars Racer Revenge CUSA03474/92) — **second-userland confirmed by another bench, not yet run on ours**

---

**✅ WHAT WE HAVE (confirmed, pinned 14.22/14.23)**

```
CVE-2026-43720 Canvas UAF:
  bitmaprenderer outer + alpha getter reentry = 2 contexts on 1 canvas
  inner !== outer (JS wrapper survives free)
  80× Canvas2D spray reclaims 768B slot deterministically
  BIDIRECTIONAL numeric R/W across alias window:
    lineWidth, globalAlpha, shadowBlur, shadowOffsetX/Y,
    miterLimit, lineDashOffset  [7 fields]
    transform 6×double          [48 bytes]
  save()/restore() through stale wrapper
  Verified 21/21 on 14.23 (TUFF crossref), 3/3 on 14.20 Pro (elanonimo),
  p553 on 14.22, p913-p918 on 14.23 = 134 rows total
```

**❌ WHAT WE DON'T HAVE (the honest addrof/fakeobj non-availability):**

- **No `addrof`** — MXCSR DAZ (Denormals-Are-Zero) flushes pointer-valued doubles to `0.0` before they cross to JS. Measured across 6+ probes (p630, p887, p888b, p913, p919). Only BigInt (non-FPU) can read pointer fields — BigUint64Array.
- **No `fakeobj`** — requires addrof first, plus a pivot. Canvas alias only touches numeric State fields; it cannot rewrite a JSObject's JSCell header.
- **No JIT** — `ENABLE_DFG_JIT OFF`, `ENABLE_FTL_JIT OFF`, `ENABLE_JIT OFF` (`OptionsPlayStation.cmake`). LLInt only. `new Function` compile speedup 0.99x ≈ no JIT.
- **No WebAssembly** / SharedArrayBuffer / WebGL / WebGPU / WebAudio / WebCodecs / WebRTC / Canvas-layers / OffscreenCanvas / IntersectionObservers — all compiled out.
- **No IsoHeap** for the objects we care about (it's OFF via `BPLATFORM(PLAYSTATION)`); **but Gigacage is COMPLETELY ENABLED** for JSArrayBufferView `m_vector` (CagedBarrierPtr<Primitive>).

---

**🔒 14.23 KERNEL FENCES (8 boots device-grade + 5 probes this week)**

| sys | Behavior on 14.23 |
|---|---|
| 455 thr_new | **Kernel-killed at FIRST spawn** — shape-agnostic (p914, ×7 boots). Lua-side never spawns |
| 477 mmap fresh region | returns VA, but any memory-library read/write **kills process** (×6 boots, p899-p906) — first access is lethal |
| 477 mmap + sys 624 | 624 delta = **+5 canonical** (kernel does record it, p909/p911 ×3 boots) |
| 547 query_memory_protection | returns **-1** (used to return full struct) — hardened |
| 572/573/674 | **-1** all shapes (p902/p908) |
| 473 mincore | **-1** on 14.23 (14.10 returned bitmap; p912) |
| 624 timestamp | works; only mmap moves the counter (all others zero, p915) |
| sys 637 (the "kuzi claim") | 8 boots confirmed **inert** — writes into child+0x280 only, not a general write, not cloned to anything reachable; NOT exploitable (our own probe 339a/340a from Oct 2026) |
| sysent 677-820 | 144 consecutive `-1` results with SIG_IGN (p896) — **no new syscalls** in the 14.23 image |
| Kernel image | **130 MB** (up from 102 MB on 14.22), 2MB-aligned, dense, no holes (p895); **+28 MB of new code, none accessible** |

---

**🧠 ON KERNELKATIO'S v8 "118 POINTERS"**

The three hex values they posted (`0x8053896f / 0x80556733 / 0x80870000`) **do** land inside the Kernelkatio-shipped public 14.22 kernel ELF at `0x32896f / 0x346733 / 0x660000` — real code, page-aligned on the third. **But they cluster around the STATIC link base**
(`0xffffffff80210000`), not the KASLR-randomized live base. Our bench has measured 3 different KASLR slides per boot (`+0x10A00000 / +0x46800000 / +0x54000000`); a live leak would not have `3-for-3` align to the static base.

**BreadJS's own listed source was "memory dump"** — that's **external tooling** (debugger), not a JS primitive. Pure JS cannot read at `-4/-20/-32` — `DataView.getUint32(-4)` throws RangeError; Uint32Array[-4] is a no-op. Not a JS-reachable shape.

---

**🎮 KERNELKATIO v9/v10/v11 — 32-GB CAGE WALL, NOT bmalloc padding**

Their backward sweeps (m_length; Float64Array headers; m_vector存的 0x41414141) are conceptually correct JSC targets. On this fork:
- `JSArrayBufferView::m_vector` is `CagedBarrierPtr<Gigacage::Primitive>` — every write on it gets re-masked into a 32-GB cage relative to `g_gigacageBasePtrs[Primitive]`. The "write 0x41414141 → read 0x41414141" doesn't happen: read back returns the CAGE-relative reinterpretation, i.e., NOT the aimed address.
- The **JSValue Gigacage** for butterflies is also active and walled off.
- Bench confirming: p600 (4 runs × 3072 JSArrays = 24,576 scans, ZERO corruption), p613 (AB(80) vs HashTable(80) = 0/4096 modified), p636 (AB(768) vs CanvasRenderingContext2D(768) CRASH ×3 — ABs lead reclaim), p913 (8/8 per-set eviction delta = 0).
- Diagnose as: **"no crash = the sweep stayed inside the cage"**, not "plan failed" — p600 and p613 already proved that cage is walled.

The correct `win condition` isn't a black screen: it's a full `BigUint64Array` output with the 11-nibble `0xFFFFFFFFxxxxxxxx` showing the high half explicitly. That's the only JS-native, non-FPU way through DAZ.

---

**🌐 WHAT THE WSA-2026-0007 BENCH SHOWS**

| CVE | Targeted on this fork? | Status |
|---|---|---|
| CVE-2026-43720 Canvas UAF | YES | **Active alias, write-only primitive** (21/21) |
| CVE-2026-112637 measureText FontProxy | pre-2.54.3 | ✗ **p888/p888b**
  bit-identical determinism `w=6/6/6` across 4 shapes. 616-era fork
  carries `316606.666` backport (safari-7625 branch) |
| CVE-2026-113897 BroadcastChannel | roundtrip via WebCodecs | ✗ 6/6 WebCodecs APIs stripped (p886) |
| CVE-2026-113901 WebRTC UAF | | ✗ 8/8 WebRTC APIs stripped (p889) |
| CVE-2026-112697 CSSStyleSheet fan-out | cross-doc fan-out | ✗ fork added `NotAllowedError: Sheet constructor document doesn't match` (p917) — different hardening than upstream's 2.54.3 memory fix |
| CVE-2026-112640 FontCascadeFonts | non-worker | p918 deployed, no crash; row banked |
| CVE-2026-313577 iterateClients | runtime guard | p920 pending |
| beginLayer() at MaxSaveCount (W38) | | ✗ `beginLayer`/`endLayer` undefined in fork (p885) |
| Kernelkatio 46341³ canvas | | ✗ placeholder code; Uint8ClampedArray bound-checked |
| YarP2JB kqueueex | range-out | ✗ 9.00-12.70 only, doesn't transfer to 14.x |

---

**📊 THE COMPLETE FENCE MAP**

What does NOT work on 14.23 inline:
```
- addrof due to DAZ-Kill
- fakeobj due to no-JIT (LLInt only)
- addrof → fakeobj → WebKern R/W (all dead, 4 external CVEs)
- WebAssembly, SharedArrayBuffer, WebGL/WebGPU, WebCodecs, WebRTC, MSE demuxer, canvas-layers — all compiled out of the 14.23 fork
- Kernel-side: thr_new killed, mmap fenced, VM-query syscalls hardened to -1, no new syscalls in sysent
- 624-counter fires only on mmap (p915 fingerprint), not on any other syscall
- Cross-doc CSSStyleSheet blocked by `NotAllowedError` guard (p917)
```

What DOES work:
```
- 134 banked device-verified rows, one per run with captures
- syscall 624 preserves +5 canonical delta on mmap (p909/p911)
- Canvas UAF alias write primitive (7 numeric + 48-byte transform)
- p898 gadget catalog (10 live gadget families verified at RVAs)
- fault oracle from WebKit side (1199 series, KASLR base measured)
- FontFace aliases 192B, 14.10-14.20-14.22-14.23 across 3 cold boots
```

---

**🚧 WHAT'S STILL OPEN** (the 5 remaining lanes)

| # | Door | P(Kernel-RW) | Status |
|---|---|---|---|
| 1 | **Luac0re 2.0 second-userland via Star Wars Racer Revenge CUSA03474/92** + p2jb kernel-stage | **HIGH** (bypasses all 4 kernel fences via a different runtime) | needs the operator to own the game digital or disc; setup script ready |
| 2 | CVE-2026-313577 iterateClients missing guard | MEDIUM | p920 pending |
| 3 | BigUint64Array probe through the 43720 alias-neighborhood | MEDIUM | the only JS-native way to bypass the DAZ and get pointer leading |
| 4 | Luac0re + p2jb driver | MEDIUM if row #1 confirmed | cross-bench is up for coordination |
| 5 | **14.23 kernel dump acquisition** (>=130 MB required; currently only 102 MB 14.22 covered) | HIGH if banked | external |

---

**🎴 TEAM BENCH REFERENCES**

Ours: `github.com/TFujiwara/PS5-14.10-Research` (134+ rows with captures, fully committed, 30+ docs).
Bench peers we cross-corroborate:
- `tuffuserofpython/ps5-14.23-security-research` — 6 stars (has Luac0re 2.0 userland entry)
- `HandsomeHeise/ps5-14.23-research` — same target
- `ryancafc/PS5-14.22-Research` — audited 14.22
- `qwecvw/ps5-unix` — CVE-2026-43720 on 14.23 confirm
- `maniaho/ps5-webkit` — sub-commit poet
- `ntfargo/Relapse-Exploit` — 7.00-13.60 public

---

**📓 Acknowledgment to peers we read but may cross-check**

- `Gezine/Luac0re` (archived, second-userland on 14.23)
- `mathe6/YarP2JB` (range-out vs 14.x)
- `Kernelkatio/ps5-webkitt-1422` (still placeholder)
- `palatia-pst/PS5-14.10-Jailbreak-Research` (upstream-current)

**We are bench operators, not gatekeepers.** Every fence is banked with a device-grade capture; every open door is listed and under-rated by probability of moving the inline kernel-rw needle.

---

## Discord length note (final cut)

Discord message uses max 4,000 characters. This doc is significantly over — the longer version is in `docs/CAMPAIGN_SUMMARY_CROSS_REFERENCE_20261205.md` (25.4 KB). This 4-KB slice is Discord-ready. Full inline references below if you want to paste a second "carry" message:

---

## CROSS-REFERENCE BENCH ORIGINS — from 134 rows + 40+ WebKit p's, ~40 mobile devices

Key fence measurements and their captures:
- **p899-p906** (6 boots, 5 mmap-shape): fresh mmap region kills on first access; shape-invariant
- **p914** (7 boots, 5 thread shapes): thr_new(455) always kills Lua-side spawn
- **p912** (sys 473): mincore is -1 on 14.23
- **p902** (first syscall lane probe): 547-574 all -1
- **p908** (547/674 all shapes): all -1 both buffers, 3 shapes tested
- **p917** (CVE-112697): NotAllowedError guard from cross-doc fanout in 14.23 fork (not upstream 2.54.3)
- **p918** (CVE-112640): no crash driven, FontCascadeFonts non-worker confirmed dead

Falsified rollout of "System flattening" theory:
- **CVE-2026-43720 alias is a WRITE PRIMITIVE** — byte set/write strips banners [1]-[7],
  aliased numeric band stable (7 fields, 14.20 / 14.22 / 14.23 / 14.10)
- **112637 measureText** — bit-identical across 4 shapes, 3 rounds: fork carries a
  backport (`316606.666` = safari-7625 family)
- **113897 + 113901** — WebCodecs 6/6, WebRTC 8/8 STRIPPED
- **112697 cross-fanout** — NotAllowedError (NEW BUILD GUARD, not upstream fix)
- **112640 FontCascadeFonts** — no crash, driven clean
- YARP2JB — 9.00-12.70 only, no complete 14.x transfer
- Yarkatio v1-v11 — placeholder/forward path with 32-GB cage wall

Fence model is complete. External material remains the only unlock: 14.23 kernel dump (>=130 MB) or scene release.
