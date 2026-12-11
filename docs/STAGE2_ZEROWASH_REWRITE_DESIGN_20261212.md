# Stage-2 zero-wash-era rewrite — design brief (live-target redirect)
## 2026-12-12 · Bench: TFujiwara fork, retail 14.23 · Status: DESIGN, not yet probed

This is the fork's next real work item: replace the upstream chain's stage-2
(FontFace UAF same-type reclaim → live-pointer disclosure) with a stage that
works in the zero-at-free era. Everything below is built from banked device
rows; nothing here is speculation about what the console does.

---

## 1) What the zero-wash era actually gives us (banked)

| Law | Row | Consequence |
|---|---|---|
| Freed CSSFontFace block zero-washed before reclaim-read | P924-1423-NOLEAK, PHASEB-LADDER10 (11/11) | reclaim cannot disclose engine pointers |
| Write-after-free STILL CONFIRMED on the style channel (one byte, engine constant) | v931_style_map (14.22) | the engine still WRITES through stale refs: setStatus-family fields reach the buffer |
| Degradation 100% selective to defaults | v931: italic→normal 54/54, oblique→normal 53/53 | every non-default style field reads "normal" post-free — fixed-point, not corruption |
| 43720 canvas alias: bidirectional 48B + 7 doubles write sled, 21/21 | P812/P840/B1 | reliable non-FontFace write primitive, top-of-stack geometry |
| Read-side of canvas State closed (DAZ + float32 fields) | B1-ONDEVICE/CORRECTION | no address disclosure through State fields, ever |
| CSSFontFace map: engine writes +0x00(rc), +0x58(T), +0x68(W), +0x85(m_mayBePurged) | p599 v4b | the four fields the 14.10 chain used |
| kc 0→1 is the no-crash oracle for addClient insertion at forged +0x58 | p580/p581 | the insertion write is observable without crashing |
| adopt path: forged +0x58 retained == T1, W2 nonzero, rc seed+1 (beacon-observed n=1) | p656 | forge mechanism works on the live adopt path |
| Null-spray survival: freed-memory-at-T1-0x60 is benign zeros, 7/7 | p599 v4i | forged tables pointing into freed regions do NOT crash — zeros = empty 1-slot table |

The pivot fact is v931: even in the zero-wash era, the engine still
**executes the client-side write paths** against the stale face
(removeClient/readStyle/iterateClients/adopt all ran in our probes). The
freed block's CONTENT is scrubbed, but the engine's code paths through it
are alive. That is the leverage the 14.10 chain used for its walk — and it
is still present.

## 2) The upstream chain's dependency map (what stage-2 must produce)

From arw.js (ours, verbatim): after `find_winner()` the thenable job needs:

- `early_real_table` = qword at winner+0x58 — a live, engine-owned
  hash-table address in `[0x1_0000_0000, 0x1_0020_0000]`
- `early_wrapper` = qword at winner+0x68 — a live WeakPtrImpl*-family
  pointer in the same range
- `winner_delta` = early_winner − WINNER_ANCHOR (geometry feedback)
- `table_offset = table & 0x3fff` drives `table_shift` (±6 clamp) —
  the 0x140-stride page-internal self-locating trick
- page0 = page_base_of(table) + 0x4000; both plans must land inside one
  1 MB chunk with string/dash stages on the same page row

So stage-2's contract is: **produce one live table pointer and one live
wrapper pointer, plus the index of a carrier they can be anchored to.**
The chain then packs graphs/stages through known geometry.

## 3) Design: live-target redirect (era-appropriate stage-2)

Idea: the freed block is zero-washed, but the **live objects around it are
not**. Instead of reading pointers OUT of reclaimed memory, plant a forged
client whose +0x58/+0x68 point AT live engine structures, and let the
engine's still-alive write paths deliver the live pointers back to us —
written by the engine itself, into memory we can read at a known time.

Form P (self-anchoring forge, three steps):

1. **UAF window** (p553/p599 trig family): free the CSSFontFace; 192B AB
   spray reclaims the slot. Zero-wash means we read zeros — fine. We don't
   read; we WRITE the forge:
   - `+0x00` refcount 2 (the seed that survives the walk, p599 v4i law)
   - `+0x58` → target-1: an address INSIDE the spray AB itself
     (self+0x98 region, the p691 LAY pattern) holding table-form
     metadata {deletedCount=0, keyCount=0, mask=7, size=8} → empty table
   - `+0x68` → target-2: self+0x70-style zeroed WeakPtrImpl-shape
     (16B: rc=1, ptr=0) — ptr 0 so any deref is a no-op, not a crash

2. **Trigger a live walk through the forged face** — the v931-proven paths:
   `face.style = 'italic'` (setStyle→statusChanged→iterateClients) or the
   GC destructor path (p599 v1/v2: removeClient reads m_table at +0x58).
   The walk reads buckets from OUR table (empty) → skips → and for the
   client-identity step calls WeakPtr/Ref paths that write fresh
   engine-side pointers INTO the structure at +0x68 (p580: `addClient`
   writes fresh WeakPtrImpl* into the forged bucket + kc increment).

3. **Read back (the addrof):** the engine's own writes landed at addresses
   WE control inside our AB. Any live pointer the engine stores through
   the forged face path is now a readable value in attacker-visible bytes.
   The +0x58 direction (real table) is the harder one: it is only written
   when the engine ADOPTS/reattaches the face (p656: forged +0x58 retained
   == T1 on the adopt path). The adopt trigger is the additive
   `document.fonts.add(face)` — after which +0x58 holding T1 is
   beacon-readable from the AB itself.

**Why this does not die to zero-wash:** every byte the engine writes on
these paths is written AFTER the wash, into memory we already own. Zero-wash
kills reads of pre-existing content; it does not kill engine post-wash
writes. The 4 kc/oracles (no-crash, retained+0x58==T1, W2 nonzero, rc
seed+1) all have banked precedents on the 14.10 bench — the device question
is whether the WRITE side survives identically on 14.23 (v931 says the
write side survived on 14.22 for the style byte; the client-insertion side
is the open probe).

## 4) Probe ladder (what to bank, in order)

| # | Probe | Oracle | Row-grade if positive |
|---|---|---|---|
| p926 | forge-empty + walk (pk=9 safe shape) on 14.23 | ALIVE beacon; no crash = the forged-empty table path survives the walk on this firmware | M |
| p927 | addClient-insertion oracle: does kc 0→1 land in forged bucket? | le(vb, kc_off) increment observed | M (addrof socket opens) |
| p928 | adopt-path write-back: `document.fonts.add(face)` post-forge | forged +0x58 region later reads == T1-shape | M (table disclosure) |
| p929 | full stage-2 handoff: feed early_real_table/early_wrapper from p927/p928 into the existing plan machinery | chain proceeds past THENABLE_* | M |
| p930 | full chain PID fire with era-stage-2 | VERDICT PID | S |

Fallbacks already banked if a rung fails: the 43720-arm variant (B) does
not need any FontFace disclosure — it needs a writable carrier + the
arena/ROP stack, and our canvas alias delivers exactly that.

## 5) Honest scope

- The design rests on write-paths-proven (v931, p599/p656) but the
  14.23-specific rungs (p926–p928) are UNMEASURED. This brief is the plan,
  not a claim.
- If p927 fails (engine never writes through forged clients in this era),
  the FontFace surface is fully closed on 14.23 and option (B) — 43720
  arm feeding UPSTREAM's back half — becomes the primary; that rewrite
  is mechanical: map our alias's 48B+7doubles channel onto
  `arw_handoff.backing` reads and the pivot sequence.
- Either way the campaign keeps its anchored deliverable: full
  infrastructure + 14.23 enablement + the era map that tells every
  future stage-2 attempt exactly which laws it must respect.
