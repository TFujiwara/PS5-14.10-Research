# KerLapse V86 "Address Leak Mode" review — 2026-12-11

File: `Telegram Desktop/Adress_leak.html` (self-titled "KERLAPSE V86:
ADDRESS LEAK MODE", German log strings). Source-review grade (S). No device
run needed for the verdict; one note maps it to our banked lanes.

---

## What it actually is

Three JS "modules" in one page:

1. **`KerLapsePrimitive`** — the CVE-2026-43720 Canvas UAF trigger in the
   **desynchronized-getter variant** (`'2d'` outer + `desynchronized`
   getter re-entering `getContext('2d')`), 150 ms sleep, same-type
   Canvas2D spray with fixed transform marker
   `(11.110011, 22.220022, 33.330033, 44.440044, 55.550055, 66.660066)`.
2. **`Addrof`** — a **stub with dummy constants**: `getFakeObjAddress()`
   returns `0x4141414141n`, `getRopChainAddress()` returns
   `0x4242424242n`, `readMemory()` returns `0n` and only console.logs.
   The German comments literally say "*** HIER MUSS DER ECHTE WERT HIN ***"
   ("the real value must go here") — the author did not have the leak
   either.
3. **`KernelBridge.runLeakMode`** — orchestrator that calls the trigger,
   then the stubs, then `window.addLog('leak_addr', ...)` which **does not
   exist anywhere in the file** → TypeError on first leak log line.

## Verdict

**Not an exploit — a UI mock of one.** The only real code is the trigger,
which is a well-known public shape (our own probes p593/p594/p616/p617/p625
used the identical desynchronized-getter variant in Oct/Nov 2026; upstream
public 43720 reproductions use it too). There is:

- no leak mechanism (both address getters are hard-coded dummies),
- no read primitive (readMemory is a `console.log` + `return 0n`),
- no addrof, no fakeobj, no ROP, no kernel anything,
- a guaranteed runtime TypeError at the "leak" step (`window.addLog`
  undefined — they reference a helper their own page never defines).

Even the leak it advertises cannot exist on this firmware by our measured
laws: the 43720 alias's State fields flush denormals at the binding
boundary and its float32-class fields cannot carry pointer doubles at all
(B1-ONDEVICE + B1-CORRECTION). A same-type Canvas2D reclaim gives a write
sled, not an address oracle.

## Trigger-variant note (one real nuance)

The page's variant differs from our p553 fixture in the getter name:
**`desynchronized` on a `'2d'` outer** vs our **`alpha` on a
`'bitmaprenderer'` outer**. Both reach the same dictionary-conversion
re-entry during `HTMLCanvasElement::getContext()`. We banked the
desynchronized shape on device long ago — p616 ran the full chain on
2026-11-04: UAF-OK → spray → alias at spray[10] → ptr-double round-trip
(`a=4141414141414141` via setTransform/getTransform) → fill/stroke/imageData
paths OK → save/restore E-phase deep reads — i.e. the write-sled + the
same DAZ conclusions. So nothing in this payload's trigger is new to the
bench either.

## Relation to lapse.lua

Our repo already carries `probes/phase24_jail_pfs/lapse.lua` (62,869 B,
scene-side, reviewed earlier in the campaign). This HTML is the
browser-side companion style of the same "KerLapse" branding — consistent
with the community-packaging pattern already banked (KK-V22, KK-V32V42):
real public trigger + branding + stubbed everything-else.

## Community-warning value

Like KK v32/v33, a user running this page will see convincing-looking
"leak" lines (`V_OBJ_ADDRESS: 0x4141414141`, `ROP_CHAIN_ADDRESS:
0x4242424242`) — **those are the author's placeholder constants, not
leaked addresses**. Anyone quoting those hex values as leak evidence is
quoting `0x4141414141`/`0x4242424242` verbatim. Worth one line in issue #77
next time we post there.
