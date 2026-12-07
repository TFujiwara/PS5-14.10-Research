Context: TFujiwara here (opened #67). We run the ZigZagBoi-lineage fork at
TFujiwara/PS5-14.10-Research — retail 14.23 console (guide WebKit
616.1.27.211.1) plus the 14.10 Lua lane. Issue #47 (vtable-offset tracker)
appears deleted, so posting the queued cross-verification data fresh.
Everything below is device-grade with banked rows and beacon logs in the
fork; raw captures available on request.

## 1) Planned-path step 3 (stateStack realloc → AB spray reclaim) measured DEAD twice

- 14.10, probe p555: `save()` ×128 reallocates the state stack; subsequent
  ArrayBuffer spray does NOT reclaim the freed buffer (0 matches).
- 14.23, probe p658: `save()` ×64 realloc + 400 AB spray across 25 size
  classes (128 B–16 KB): zero marker matches, all ABs zero-filled.
- Mechanism correction from our p613: IsoMalloc is OFF on this port
  (OptionsPlayStation.cmake:211), libpas OFF (:284/:286) — the "IsoHeap
  isolation" explanation is retracted; whatever separates the allocations
  (size-class admission or allocation path) it held identically on both
  firmwares.

Your README's planned path lists "Grow stateStack — realloc frees old
buffer — AB spray reclaims it" as step 3. Unless your V573 500× Canvas2D
spray behaves differently, that step dead-ends — question (1) below.

## 2) State-field pointer machinery — can a UAF alias carry a pointer double?

14.23 device, 7/7 passes (our B1 run):

- Plain typed copies preserve denormal bits: canary `0x00010000A1B2C3D5`
  round-trips Float64Array→Number→Float64Array unchanged (7/7).
- Every CanvasState double field flushes at the binding boundary:
  all six transform coefficients, globalAlpha, at top-of-stack, at
  save-depth 8, and after restore — readback exact 0.0 in both directions.
- lineWidth/globalAlpha are float32-class: a pointer-valued double
  underflows to 0.0f on cast regardless of DAZ. Positive control: the
  reject path preserved the spray-wave marker through the alias —
  readback `0x408F980000000000` decodes to 1011.0 = 1000 + spray[11]
  (alias live, store rejected, field structurally incapable of carrying
  a 64-bit pointer double in either direction).
- 16-fresh-context fanout control: zero canary reads.

Honest gap: we did NOT specifically test lineDash (Vector<double>) — your
step 5 (`getLineDash` through a forged Vector in an AB) uses a different
storage path and may not share this constraint. Question (3).

## 3) 14.23 complete CVE battery — all reachable families device-negative

| Lane | Verdict (row) |
|---|---|
| CVE-2026-43720 alias | write-only: DAZ flush + float32 fields (B1-ONDEVICE) |
| CVE-2026-112637 measureText | deterministic, non-corrupting (banked) |
| CVE-2026-112697 Sheet fanout | fork-added constructor guard (banked) |
| CVE-2026-112640 FontCascadeFonts | no crash (banked) |
| CVE-2026-313577 iterateClients | set-event channel DEAD for JS-API loads: valid-font control dispatched zero events of all four kinds; delete-during-flight is a naive no-cancel (P920/P920B) |
| CVE-2026-113897/113901 | components stripped (p886/p889) |
| CVE-2026-65341 SMIL | timeline seek not honored: `setCurrentTime(400000)` returns, post-seek `getCurrentTime()` = 0.000 — bindings present, engine inert, same shape as the stripped MSE/WebCodecs/WebRTC (B5-ONDEVICE) |
| Kernelkatio v22.15c ladder | 59/59 intact-marker readbacks across 7 size classes, 0 JACKPOT (P921-ONDEVICE) |

Cherry-pick divergence worth flagging for cross-14.x claims: 14.23 behaves
POST-fix on `BigUint64Array.includes(-1n)` (upstream 2026-10-21 fix
backported here; 14.10 was pre-fix per hex0x42424242's #241) but PRE-fix on
the `Array.prototype.splice` realm-pollution shape
(`[1,2,,4].splice(0,2,9)` → `[9,2,4]`; 2026-09-30 upstream replacement
absent). CVE transfer between 14.x firmwares needs per-firmware batteries.

## 4) For the FontFace-side chain (pairs with kabangast's PR #66)

Our 14.10 lane solved WebProcess text base: VP leak via the FontFace UAF
walk chain (p691: hash table → WeakPtrImpl → CSSFontFaceSet → vtable),
**CSSFontFaceSet vtable RVA = `0x724DB28`** (p807 linear base-search,
refined by p817 magic-gated discovery), delta invariance 16/16 across 15
ASLR slides (p804). Formula: `WebProcess_base = VP − 0x724DB28`; 9 vtable
slot function pointers also banked. See EXPLOITATION_STATUS.md in the fork.

## Asks

1. On your bench, does ANY ArrayBuffer spray reclaim a stateStack realloc
   buffer on 14.10? Or does your step-3 plan rest on V673-style
   alias-through-state only?
2. The vtable-offset question lost its tracker with #47's deletion — please
   re-open one. We can contribute the 14.10 FontFaceSet base chain above
   (VP + RVA), though our banked region is the FontFace lane, not the
   CanvasRenderingContext2D vtable specifically.
3. lineDash double channel: does a denormal or unique-wave double survive
   `setLineDash` → `getLineDash` through your V573 alias on 14.10? If yes,
   your step-5 read lane is alive on a path where our State-field lanes
   flush.

Logs/rows: fork TFujiwara/PS5-14.10-Research — beacon logs under
`tools/browser_runner/beacon_logs/`, ledger `results/INDEX.md` (134+ rows,
append-only, per-run graded). Happy to share raw captures for any row above.
