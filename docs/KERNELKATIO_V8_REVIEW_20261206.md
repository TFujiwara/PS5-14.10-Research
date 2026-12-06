# KERNELKATIO v8.0 review — the "118 pointers" claim vs the audited 14.22 kernel
## Date: 2026-12-06 · Audience: Kernelkatio + BreadJS + Akash/Luka testers

The claim in chat (06/12/2026 14:17): *(paraphrase)* "walked the JSC Heap
backwards, found 118 valid 64-bit pointers; off=-4 = 0x8053896f,
off=-20 = 0x80556733, off=-32 = 0x80870000; plan v8.0: overwrite those
exact offsets with 0x41414141, force GC, reach crash."

## 1. The three values DO land inside real 14.22 kernel code — verified

I disassembled the public 14.22 kernel ELF we hold
(`kernel_1422.elf`, sha256 `c2ee7796…`, byte-identical to the public
mirrors since 2026-11-19) and all three reported values — interpreted as
the LOW 32-bit halves of kernel text pointers `0xffffffff8xxxxxxx` —
land inside the R-X text LOAD `0xffffffff80210000 … 0xffffffff80ef0000`:

| claimed low32 | image offset | content at the address |
|---|---|---|
| `0x8053896f` | `0x32896f` | inside a function doing `mov rsi,[rbp-0xe8]; cmp rsi,0x20000` — a 128 KB capacity-check shape |
| `0x80556733` | `0x346733` | inside code byte-comparing `/ h o s t /` (`0x68 0x6f 0x73 0x74 0x2f`) — a sandbox/jail path-prefix check |
| `0x80870000` | `0x660000` | page-aligned; right after a `pop rbp; ret` epilogue, into a `lea eax,[r15-0xa0]; shr eax,4; movsxd rax,[rcx+rax*4]; jmp rax` jump-table dispatch |

So under the "these are kernel code pointers" reading, they are *real*
kernel text addresses — the values are not random noise.

## 2. …but the KASLR slide is the killer: static-image signatures

Our device-grade fault-oracle sweep measured 14.22/14.23 boot slides:
`+0x10A00000` (14.23 boot of 2026-12-05), `+0x46800000`, `+0x54000000`
(14.10 boots) — KASLR is never slide≈0 on 14.x. If these were pointers
from a **live** kernel boot, the three values would cluster within a few MB
of the **live** base, not within 7 MB of the **static link base**
`0xffffffff80210000`. Three-for-three clustering right above the static
base is the signature of someone reading the **published static kernel
ELF** (available publicly since 2026-11-19 on multiple mirrors) — not a
JS-reachable leak from a live WebProcess.

## 3. The mechanism question (this is the one that decides everything)

BreadJS's own line — *"The output is a jemalloc heap pointers"* — is the
tell: `jemalloc` doesn't live anywhere in the PS5/WebKit userland we
audit; the fork's allocator is **standard bmalloc** (`USE_ISO_MALLOC
OFF`, libpas OFF per `OptionsPlayStation.cmake`; p613), and our banked
WebProcess heap pointers are `0x1000xxxxxxx`-shaped, not 32-bit — but
more importantly: a `memory dump` output is **external tooling**, not a
JS primitive.

Concretely: pure JS has **no legal way to read at `-4`, `-20`, `-32`**
of a live buffer — `ArrayBuffer`/`Uint32Array` negative indices are
no-ops, `DataView.getUint32(-4)` throws `RangeError`, and the 43720
alias reach is typed to numeric State fields only (it cannot walk below
its own struct). So the plan "walk backwards with a memory dump" is the
same as the plan "walk backwards with a debugger" — it requires tooling
outside the sandbox, and it isn't an exploit primitive until it can be
done **from JS**.

## 4. "Overwrite with 0x41414141, force GC, crash = pointer hijacked" is the wrong win-condition

If the offsets `-4 / -20 / -32 / -72` truly contain **JSC cell headers**
(StructureID 32-bit + butterfly pointer — the standard JSC cell layout),
then writing `0x41414141` into any of them **will** crash the process in
the next GC pass regardless of whether those fields hold a kernel
pointer, a heap pointer, or a structure ID. A crash there proves the
engine **uses** the field, not that it was a pointer aimed at the
kernel. Conversely, if the fields are nothing but your own backing-store
metadata, a crash proves allocator bookkeeping.

The real win-condition for an info leak is:
**a full 64-bit read out of `BigUint64Array` — 11 nibbles, showing the
`0xFFFFFFFF` high half explicitly.** An 8-nibble truncation like
`0x8053896f` can never distinguish "kernel pointer" from "static ELF
file byte" from "garbage half of a WebProcess code pointer." The
BigUint64Array path (BigInt, no FPU) is the only JS-side way to bypass
the DAZ/float64 kill that our bench confirmed across 6+ surfaces
(p913-p914 heap-eviction pilot, p888 measureText, p630 stack, p919
Kernelkatio-equivalent ladder etc.).

## 5. What our bench can already contribute (and can run on-device today)

- **The complete audited 14.22 kernel ELF** — sha256-verified to the
  public mirror; 65 ungated handlers fully disassembled, all offsets
  decoded; anything that reads a full 64-bit pointer out of this fork
  can be **named against a specific function on the static 14.22
  kernel** to `.1-instruction` resolution with the numbers your team
  supplies.
- **A per-boot KASLR slide oracle** for 14.22 (via HTTP-served Lua
  beacon or the 1199 WebKit sweep). With a slide in hand, your
  truncated low-32 values become unambiguous: **either they are inside
  *(static_base + slide, ± few MB)*** → real live kernel pointer, **or
  they are inside the static image** → reading the published ELF, **or
  they are garbage halves** → not kernel pointers.
- **A loader that runs the v8.0 shape end-to-end** — with our 43720
  alias live (p553-cve-2026-43720_public_poc_share.html), we can link a
  BigUint64Array dump of the surrounding sprayed heap and report
  whether the exact claimed offsets really contain kernel-shaped
  pointers *from the JS sandbox* — which is where the difference
  between "a real kernel-rw lead" and "an external debugger read" is
  made.

## 6. What we do NOT share as a belief

Our bank says no JS-reachable primitive in 14.22/14.23 leaks a raw
`0xFFFFFFFF…` pointer:
- `thr_new` ships dead (7 boots, p914)
- `mmap`'s fresh 477 region is kernel-fenced (6 boots, p899-p906)
- `547 / 572 / 573 / 674 / 473` hardened to `-1` (p902/p908/p912)
- sys 637's "bypass" (kuzi 2026-10-23) is the **inert GPU-memory-limit
  write** per our own device capture `123a / 339a / 340a` from
  2026-10-22 — the qword lands at child+0x280 and does not move the GPU
  ceiling (346b reproduced on-device)
- 14.23 sysent 677–820 (144 rows) all `-1` with SIG_IGN, no new surface
  (p896)
- JIT/DFG/FTL compiled out; WebCodecs/WebRTC stripped; IsoHeap OFF

So the 118-pointers claim, if real inside the JS sandbox, would be the
**newest info-leak outcome on any 14.x firmware to date** — and it
deserves the strongest fail-safe verification rather than a GC crash as
the gate.

## 7. The exact evidence we'd like back (from Kernelkatio / Akash / Luka)

1. The **full 64-bit** (`0×`) `BigUint64Array` output of each claimed
   pointer (not the 32-bit truncation).
2. The **complete JS statements** that performed the reads (paste them
   verbatim — we will execute the identical lines on our 14.23 bench
   and publish side-by-side captures).
3. The **firmware build** (`26.07-14.22.00` vs `26.07-14.23.00`), because
   our 14.22 vs 14.23 kernel audit files are publicly sha-hashable: the
   exact VA-solved functions only match on 14.22.
4. Whether the "memory dump" came from **on-device tooling** (which is
   external to the sandbox) or from **`BigUint64Array` reads inside the
   WebProcess** — this is the boundary between "a leak" and "a
   debugger read".

Without those four, v8.0 is not a kernel-rw lead; it is an external
debugger read of the public kernel ELF and a planned GC-corruption
crash.

## 8. What remains live after this claim

Live paths (in order of probability):

| # | Direction | Probability | Why |
|---|---|---|---|
| 1 | Luac0re 2.0 + p2jb kernel stage via CUSA03474/92 |_MEDIUM-HIGH_ | the второй userland goes around the mmap and thr_new fences entirely |
| 2 | CVE-2026-313577 iterateClients guard missing (p920) | MEDIUM | our field; the driver is pending |
| 3 | CVE-2026-112640 FontCascadeFonts non-worker (p918) | MEDIUM | driver pending |
| 4 | BigUint64Array-driven read-only probe of the 43720 alias neighborhood | MEDIUM | the only JS-native way to test "backwards" reads honestly |
| 5 | CVE-2026-65341 SVG SMIL overflow | LOW-MEDIUM | DoS-shape |
| 6 | Scene release / a 14.23 kernel dump | HIGH, external | already banked |
| 7 | Kernelkatio v8.0-as-described | **unverifiable until the read path is disclosed** | blocked on the four items in §7 |

— ng643, 2026-12-06
