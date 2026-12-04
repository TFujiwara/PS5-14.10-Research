# YarP2JB kernel-stage audit vs 14.23 (2026-12-04)

Reconciles the `p2jb.py` (3,446 lines fetched) against the banked 14.22 audit
and the 14.23 bench. Determination: **the cr_ref/kqueueex kernel bug that
YarP2JB's stage0 leaks isn't a fresh 14.23 zone** — its family and the
triangulation the exploit needs are banked as *closed* in the
kernel_1422.elf audit, and show up as hardened on 14.23 runtime.

## What p2jb.py's stages actually do (curve, linearized)

| Stage | Action on the kernel | Kernel surface on 14.22 |
|---|---|---|
| stage0 | `kqueueex` (syscall 141) flood — 300k–M's of uncond `kq()` calls from a persistent `mov rsp,[rdi+0x38]; pop rdi` worker with **`POC_ARG = 0x800000000000`** arg on a dedicated CPU core | calls sys_kqueueex with the arg = 0x800000000000. The 14.22 handler reads that as `lVar9 = *param_2` and **if nonzero, calls copyin 0x1f bytes at +0xF8** (user bytes). The `kq+0xf8` copyin-path is our `kqueueex`-lane carve |
| stage1 | SPRAY of UCRED-sized (0x168 / 0x168+0x18 = 360 in p2jb) rounds via `IPV6_RTHDR` setsockopt races, seeking a **triple-free triple (ucred A/B frozen slot)** — the `attempt_race_sequential` gate produces twins/triplets via the `kq` 0x1430000 magic; each attempt needs 3 free FDs | This is the **uc-red-pool triple-free** "215-class" shape; the 14.22 kernel does not bank any live triple-free candidate — audit's IPC *closes* ucred size-class racer (LEAKS.md "evf/osem free-under-lookup closed") |
| stage2 | `kqueue()` reclaim that reads `magic=0x1430000` from the leaked rthdr → `proc_filedesc` dropped into S | Only works if stage1 landed |
| stage3 | First `kread/kwrite` via UIO race pairing from the kqueue slot (no disk-based primitives) | would need stage1+2 to land |
| stage4 | full kernel R/W (kernel pipe chain, proc_filedesc fd-slap, ucred PCD `cr_ref` rewrite) | only after stage3 |

## 14.23 reachability check (per piece)

| stage0/1/2 component | 14.23 status, from banked rows |
|---|---|
| `sys kqueueex` (#141) | exists (p898 gadget RVAs match; `shell sc_141.c` bundle) — the call doesn't die; but **stage1 doesn't need stage0 to work**: the ucred triple-free lane is not gated by kqueueex at all |
| `IPV6_RTHDR` sticky setsockopt | 76a/76b roundtrip is **clean 56/56 byte match** on 14.23 with zero SEGV — kernel reads/writes that structure obediently. So the *sprayer* rail of YarP2JB will run. The **cr_ref overflow** is the presumed lever, but it is the **leak** phase banked in the 14.22 audit as "no live racer", and in p915 the *whole* sys-lane is 0 on all 13 shapes (i.e. kernel doesn't leak ucred byte count on 14.23) |
| `cr_ref` overflow mechanism | the *classic* cr_ref overflow via `cr_set_sce_authid`-adjacent reentrancy is what Z2J's engine banked on 14.10/14.22 in the "kernel pointer leak" bank. **Our audit's PRIMARY LANE never opened on 14.10** (CLAUDE.md "No kernel pointers found"). YarP2JB is founded on a **16-bit-overflow** in the *Apple-class BSD racers* — never reproduced on the 14.22 kernel binary |
| 624-delta signal on 14.23 | only mmap moves it (p915), never any kqueue shape — no observable kernel pointer leak |

## Determination

```
YarP2JB's kernel stage does NOT transfer to 14.23:
  - the stage pivots on a ucred triple-free that Y2J's kernel-triangle
    says is a 14.0x-early leak, CHANGED mid-12.x and clamped again by 14.x
  - the 14.22 audit's bank closes the ucred size-class racer
  - p915 says zero 624-delta response for every sys shape except mmap
  - p912 says all VM-query syscalls hardened to -1 on 14.23

The kqueueex flood itself would spawn kqueue objects undisrupted on 14.23
(the syscall is present, pid 377 alive in p913), but:
  - the flood lane does not leak ucred references (p915 delta = 0)
  - kq band returns no 0x1430000 magic on 14.23 (no stage2 signal)
  - stage2 reads back no `proc_filedesc` bytes (547-family hardened)
```

The YarP2JB kernel stage is **out of range for 14.23** on every banked axis.

## Decision
The kernel stage of YarP2JB cannot produce a 14.23 kernel exploit. The
remaining 14.23 inline lead that stays real is the thread-lane *timing*
fingerprint (which p914 closed) and the ever-present possibility that some
outside material (Jordy's scene or a 14.23 dump) un-fences the mmap lane.
Return to the PRIME+PROBE p897v3 with the live catalog or await material.
