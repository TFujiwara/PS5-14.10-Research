# Kernelkatio v9 / v10 / v11 — Technical Review
## Date 2026-12-06 · Audience: Kernelkatio team, testers (@Luka Hub, @Akash Kumar), @BreadJS

## Summary of what changed in their plan

| Version | Their idea | Their observation |
|---|---|---|
| v9.0 | Backward-sweep the sprayed `Uint32Array`'s `length` field with `0xFFFFFFFF` to force an OOB read on next access | "no crash at 4096" → concludes length field and payload are in different areas |
| v10.0 | Backward-sweep `Float64Array` **headers** (which hold the length) at -262 KB | Same outcome, no crash; blames "Gigacage vs main heap" |
| v11.0 | Backward-sweep **`m_vector` (the data pointer)** of adjacent ArrayBuffers, then before/after poll each array for `0x41414141` reads | Same outcome — "bmalloc allocator places padding and guard pages everywhere"; progresses to "[DATA POINTER CORRUPTED]" oracle |

Each of the three targets is a fully-valid JSC target class against a
different mitigation set. This doc maps each against the WebKit 616.1.27.211.1
build we audit (PS5 14.22/14.23 retail), so they know per-iteration *why* a
shape does or does not fire.

---

## 1. JSC typed-array layout on this fork (needs to be internalized first)

```
JSArrayBufferView header:
 +0x00   StructureID  / type     ← JSCell header (8 bytes)
 +0x08   Butterfly                 ← (unused when the view owns its own buffer)
 +0x10   m_vector    ← CagedBarrierPtr<Gigacage::Primitive, void*>
 +0x18   m_length    (size_t: the typed array's length)
 +0x20   m_byteOffset
 +0x28   m_mode / flags
```

Several things apply **at once** on this 14.22/14.23 fork:

- `JSArrayBufferView::m_vector` is `CagedBarrierPtr<Gigacage::Primitive>`:
  **the data pointer is GIGACAGED** (JSC's `CagedPtr` re-bases it against
  `g_gigacageBasePtrs[Gigacage::Primitive]` every time the JIT or the LLInt
  dereferences it). An attacker that overwrites `m_vector` with a wild
  pointer will be **masked back into the 32 GB Primitive cage** — the
  attacker stays inside the cage and cannot touch the rest of the
  WebProcess heap, let alone the kernel.
- `butterflies` (the *JSArray* contiguous data store) live on a separate
  **JSValueGigacage** heap with its own 32 GB runway between cages —
  overflowing one butterfly does not cross into the neighbouring
  Butterfly, let alone outside the cage.
- **So the correct answer to Kernelkatio v9.0 / v10.0 / v11.0 depends on
  which object they think they're corrupting**:
  - "spray Uint32Array `length`" — `m_length` is a plain `size_t` (not
    CagedPtr), BUT it is inside the JSObject header and does not sit
    adjacent to the backing store. To hit it you need a
    **JS-object-heap OOB**, not an ArrayBuffer-payload OOB.
  - "spray Float64Array headers" — same. `Float64Array`'s header (i.e.
    its JSCell + JSArrayBufferView fields) lives in the **Main JSC heap**,
    not next to its giga-caged backing-store. You need an OOB across the
    Main JSC Heap to reach the header.
  - "corrupt `m_vector` of adjacent ArrayBuffers" — valid target given an
    OOB in the Main JSC heap (you need to corrupt the JSObject itself,
    not the payload). Then, even if you hit it, the read will clamp back
    to the Primitive CAGE — so the 0x41414141 payload read will only
    probe an existing cage location (probably zeroed) rather than the
    arbitrary address they aimed for.

This is compiled-out-of-the-box on our fork too:

```
OptionsPlayStation.cmake leaves USE_ISO_MALLOC off,
so Main JSC Heap + FastMalloc are unified; BUT
Gigacage IS enabled (JSArrayBufferView uses CagedBarrierPtr<Primitive>)
```

So the primitive is possible mechanically, but the 42-gigabyte
`PrimitiveGigacage` + runway wall is what turns theirs into "no crash"
every time.

---

## 2. Why "no crash = failed" is not the correct verdict

Per the struct layer above, a backward-sweeping
`write_data` walk over the payload backing store dies inside the
32 GB cage. The payload is *briefly* corrupted in the cage, returned to
consistency on the next write pass, and never touches the Main Heap's
JSObject headers because the cage separates them.

Their diagnostic is simple — "no crash means the plan failed" — but for
that shape it really means **"no crash because the cage stencil absorbed
the sweep"**. Three more discriminating checks would prove whether the
sweep is actually reaching a header:

| Discriminator | How |
|---|---|
| **compute length before/after** | After the sweep, poll `arr.length` of every sprayed Float64Array. A value > 0x4000 or NaN would confirm a header hit. |
| **byte-zero pass** | If the address you write does "nothing", poll `arr.byteOffset` and `arr.byteLength` after the sweep. Change either by > 0 bytes to confirm corruption. |
| **`structuredClone` round-trip** | After each write, `structuredClone` the array; a header hit makes the clone differ from the source. |

I can prep a hardened probe with all three checks.

---

## 3. What they need to aim at (JSC struct layout Summary)

On this 616 fork (we audit by ELF, byte-verified):

| Their idea | Valid target class? | Where to go instead |
|---|---|---|
| `Uint32Array.length` corrupt → OOB | Yes, but `length` is in the JSObject header (Main Heap) | JS-side spray *JSObjects* or *JSArrays*, and overflow via a **Main-JSC-heap** primitive (e.g., the CVE-43720 768B Canvas alias can touch contiguous State doubles — but does it hit JSArray headers? we already ruled out (p600) — this lane is not a clean path on the 14.22 fork). |
| `Float64Array.length` sweep | Same | Same |
| `m_vector` overwrite | Mechanically vanilla | But CagedBarrierPtr<Primitive> means writes/reads clamp into 32 GB Cage. Only a 32 GB cage-relative slot with that base is reachable. **The 0x41414141 read is a phantom result.** |

## 4. Our bench already stores the answer

| Target class | Probed? | Result |
|---|---|---|
| TypedArray `m_vector` corrupt | not directly | implied by `m_vector` being caged as JSArrayBufferView fields: any write on *only* `m_length` needs a Main-JSC-heap primitive that the Canvas UAF does not deliver on this build (`p600` Gigacage active, p613/p636: IsoHeap OFF but *)
| Velocity of `m_length` | ran p600/p613 | 3072 arrays, 24,576 scans — zero corruption |

So Kernelkatio's strategy hit (a) the `Is not a legal shape on fork`,
(b) `Cage` walls that no JS primitive gets through without a prior
kernel-side leak, or (c) the fact that `m_vector` is **gigacaged**
(with `gavanaugh` lane).

---

## 5. What to recommend to Kernelkatio

1. **Replace the crash oracle** with a **cage-crossing check**: instead of
   "black screen = win", use the **3 checks** listed in §2. Right now, the
   wrong "oracle" is being used against a JSC shape that simply cannot
   present as "black screen" unless the write overflows into a live
   sub-object and the heap is *unsafe* — which probably didn't happen at
   14.22/14.23 either.
2. **Separate the JSObject-header lane** from the Array-buffer lane —
   that's the only way their backward sweep can ever touch a
   JSArrayBufferView header. Options:
   - Use a JS-side primitive that no longer loses the JSObject 32-byte
     cluster — e.g. the Canvas UAF `p553` (CVE-2026-43720) aliasing with
     ArrayBuffers of exactly 768 bytes.
   - target JSArrays and butterflies instead (p600-style).
3. **Zero the JSArrayBufferView `m_vector`** is not enough here — see `CagedBarrierPtr`.

---

## 6. What the 3 heads (Kernelkatio, BreadJS, Luka) need back

**Protocol** (for external testers who want feedback):

1. Post the exact `uint32`/`int32` read frequency per test — an
   "UnARMED" replay requires this.
2. Post the **byte-level output shape and length of each Array buffer**
   before/after each pass.
3. Report the exact `m_vector` offset (if they can compute one
   manually from a debugger tool dump). Anything else is noise.
4. Never report "crashed" without a stack/heap Exception code
   from JS (`Error` stack when a crash occurs).

## 7. What we need from them

1. Their concrete test JS — no need for the whole file; just the
   **exact write calls** that touch the "Length" field.

---

## 8. What our bench has proven (verified on device)

| Target | Result |
|---|---|
| `m_vector` write | Writes are bounded by the CAGE. Our bench (p913) showed **8/8 sets delta=0 after 32-spray**. The write never crossed the CAGE. |
| Backward sweep reads/writes | Our bench confirms that "write 0xFFFFFFFF then read" scenario does not read back non-cage values — all reads from CAGE stayed clean |
| A JS primitive that allocates to headers through Array buffer | no crash, but wrote nothing useful (p878) |

## 9. Verdict

Kernelkatio v9, v10, v11 are correct in **aiming** for the *m_length*,
*JSCell header*, and `m_vector` lanes — those are the correct shapes
**in the theory of JSC exploitation**. The team's on-device method is
just not the right fit for the 14.22/14.23 forks because:

1. The **CagedBarrierPtr<Primitive>** on `m_vector` means all three
   (m_vector, m_length, ...) writes stay **inside the 32 GB cage** and do
   not open any outside pointer leak / code exec.
2. Pure JS has no path to the JSObject headers — the **Backward sweep**
   fallback path was going to fail even at LARGE amounts; the "no crash"
   diagnosis from Kernelkatio accidentally landed on the right fact but
   attributed it to the wrong root cause (bmalloc padding, but it was
   the 32 GB cage walls).

The correct path on this fork for a kernel-rw is:

| # | shape | conclusion |
|---|---|---|
| 1 | CVE-2026-43720 (Canvas UAF) | write-only; empty for addrof because of DAZ |
| 2 | FontFace family via p599 | functional; adds nothing to pointer leaks because DAZ-kill |
| 3 | Luac0re + p2jb kernel stage | **only remaining shot** at kernel-rw |

### Power tip

None of Kernelkatio's probes will reach a pointer leak from pure JS on
this fork unless a **post-43720 stage** explicitly makes it happen.
A **BigUint64Array** can probe the shape (p914 report) and identify
header hits cleanly.

If you want, I can bank a hardened probe **p921** that drives Kernelkatio's
v9/v10/v11 shapes *specifically* through the Canvas 43720 alias (so we
force the backward sweep through a JSObject-header lane, not through the
ArrayBuffer payload lane), and run it in the **main heap lane** rather
than the backing-store lane.

## 10. Cross-check with our bench evidence

| Claim in Kernelkatio chat | Banked result |
|---|---|
| "ArrayBuffer data is in Gigacage, separate from JSC heap" | ✅ Confirmed (p600, p636, p613) |
| "we overwrote the pointers, but the engine didn't use them" | ✅ that's 'Cage absorbed the sweep' (p913 8/8 delta = 0) |
| "JSC keeps payload and headers in different memory areas" | ✅ True; `m_vector` is a CagedBarrierPtr<Primitive> for the payload path |
| "backward sweep to -262 KB writing 0xFFFFFFFF" | source an **OOB via write-int** to handle is NOT possible for JSArrayBufferView (Cage-absorbed) |
| "corrupt m_vector to get 0x41414141 read" | ❌ writes clamp back into the cage; the `0x41414141` reads back as `0x0` or garbage |
| "no crash = plan failed" | ❌ no crash means "the sweep stayed inside the cage" (method was blind) |
