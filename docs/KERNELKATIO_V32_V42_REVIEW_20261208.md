# KernelKatio v32–v42 batch review (12 Telegram payloads) — 2026-12-08

Files reviewed from `Telegram Desktop/`: Targeted Length Corruption.html (v39),
JSC OOB Primitive.html (v38), v37.0.html (v37), Ogscriptkid.html (v36),
Precision Spray.html (v35), V34.0.html (v34), TheLeaker.html (v33), V32.html
(v32), Pure JSC Shapebreak.html (v42), Pure JSC Shapebreak2.html (v42 var),
Wasm OOB Attempt.html (v41), v40.0 Code (JSC ArrayBuffer Corruption).html (v40).

Source-review grade (S). No device run needed for the structural verdicts;
the one optionally bankable device check is noted at the end.

---

## Common template

Every payload is the same chrome + the same 5 phases:

1. `createImageBitmap(canvas)` × 200
2. `close()` on every victim
3. "GC pressure" (`new ArrayBuffer(5–10MB).fill()` × 30–50)
4. A spray with fake markers (`0x41414141`, `0x13371337`, fake lengths
   `0xFFFFFFFF`, fake JSCell "headers" as array contents)
5. A readback probe (`width`/`height` of closed bitmaps, or
   `.length`/`.byteLength` of untouched targets), with hex-string heuristics
   like `hex.startsWith("0x0000")` counting as "pointer leak"

Footer credits: "Dr. Senior, BreadJS, P, Akash, Matte & OG ScriptKid". One
payload is literally named `Ogscriptkid.html` (v36). Same repack pattern as
v22.15c (row KK-V22): community shapes under new chrome, daily version bumps
(v32→v42) creating an impression of development.

## Structural verdicts (per payload)

| v | Title | Trigger | Oracle | Device prediction on 14.23 | Verdict |
|---|---|---|---|---|---|
| v32 | Detachment UAF | ImageBitmap close() | `w!==128` on CLOSED bitmaps | **prints SUCCESS with 200 "anomalies" — zero corruption needed** | broken oracle; false-positive machine |
| v33 | addrof Leak | ImageBitmap close() | `isLikelyPointer(w)` — top16 of double(w) | closed → w=0 → `0x0000...` = "pointer" → **SUCCESS fake leak `0x0000000000000000`** | broken oracle; false-positive machine |
| v34 | Controlled Leak | ImageBitmap close() | hex(w).startsWith("0x4141") | w is an integer-valued double; can never start 0x4141 | negative by construction |
| v35 | Precision Spray | ImageBitmap close() | hex(w).startsWith("0x3FF1") (1.1) | width is an integer; 1.1 unreachable | negative by construction |
| v36 | DOM-Type Spray | ImageBitmap close() | `w!==128 && w!==0` | closed → 0 → correctly silent | coherent oracle; clean negative on ANY WebKit |
| v37 | Exact Type UAF | ImageBitmap close() | `w===256` from same-type spray | close() neuters the wrapper (m_imageData=nullptr, per WebKit); new bitmaps allocate NEW C++ objects; closed wrapper can never read 256 | negative by construction; structurally void trigger |
| v38 | JSC OOB | **none** — no free, no UAF | hex(victim[i]).startsWith("0x0000"/"0xFFFF") | victim=[1.1..4.4] → 0x3FF1/0x4001/0x400A/0x4011 → never matches | theater; negative by construction |
| v39 | Targeted Length Corruption | **none** | `target.length !== 128` | TypedArray.length lives in the JSObject header — data spray into OTHER typed arrays cannot touch it | theater; JSC layout misconception |
| v40 | AB Corruption | **none** | `ab.byteLength !== 64` | byteLength lives in the ArrayBuffer JSObject header — unreachable by data spray | theater; JSC layout misconception |
| v41 | Wasm OOB | WebAssembly.Memory | view length | `typeof WebAssembly === "undefined"` on this fork (p601 + our 14.23 census) → **instant ReferenceError, caught as "Fatal Exception"** | dead on arrival; independently confirms Wasm-absent |
| v42 | Shapebreak (×2) | none on the probed victim | hex(victim[i]).includes("1337") / starts 0x0000/0xFFFF | victim Float64Array holds 1.1..4.4 → never matches | theater; "fake JSCell headers as array contents" is a layout misconception (JSCell headers are in JSC heap object headers, not in typed-array backing data) |

## The decisive structural argument

**`ImageBitmap.close()` is a spec'd neuter, not a free-after-use.** In
WebKit, close() clears the C++ object's ImageData ref (`m_imageData =
nullptr`); width/height then read 0 from the same still-referenced C++
object. No stale pointer survives anywhere:

- The JS wrapper keeps a live reference to the C++ ImageBitmap until GC.
- The C++ object keeps a NULL (not dangling) pointer to its data.
- The freed backing store, if reused, has no one pointing at it.

So even a **perfect** reclaim of freed ImageBitmap memory by any spray
yields nothing — there is no dangling reference to exploit. v32–v37 attack
a controlled, spec-mandated detach. This is the same cross-type/neuter
family our bench already closed on-device: cross-type reclaim DEAD
(p647–p650, 13 probes, 100%), AB spray does not reach DOM-object classes
(p555/p658), Gigacage/JSC-heap separation (p600).

## The false-positive trap (community warning)

v32 and v33 will print **"SUCCESS"** on any spec-compliant WebKit with zero
corruption, because their oracles treat the post-close width=0 as a signal:

- v32: `w !== 128` on closed bitmaps → 200 "anomalies" → "We have a true UAF!"
- v33: `isLikelyPointer(0)` → `0x0000000000000000` counted as "POINTER LEAKED"

If scene users post v32/v33 "SUCCESS" screenshots as evidence of a working
exploit, those screenshots are the false-positive machine, not corruption.
Neither outcome (SUCCESS or No UAF) carries information about memory state.

## Nothing touches our measured laws

None of the 12 payloads: triggers CVE-2026-43720, touches FontFace/FontFaceSet,
exercises the stateStack depth or the DAZ band, calls setCurrentTime, or
drives any kernel-fence probe. Zero overlap with the banked 14.23 battery;
zero new mechanism.

## Optionally bankable device check (p922, one click)

A 30-second page could bank device-grade: (a) ImageBitmap neuter
fingerprint — 200× close → width==0 readback (validates the structural
argument on this firmware); (b) the v32 oracle run verbatim → show it
printing "SUCCESS" with zero corruption — a device-grade debunk useful for
the community and for issue #77. Only worth a run if we want the debunk on
record; the source-review verdict stands without it.
