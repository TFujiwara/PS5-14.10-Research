# SYSCALLS review — 2026-12-04 (P894-analysis)

Reviewer pass over `E:\Proyectos\WIP\PS5-1410\SYSCALLS` (the consolidated 14.22
audit package: HUNT_MATRIX, MEMCORRUPT_FINDINGS, LEAKS, OOB_R5, P3_FINDINGS,
CUSTOM_SYSCALL_AUDIT, CONSOLIDATED_AUDIT, checklists) with **fresh
instruction-level verification against `kernel_1422.elf`** (capstone, live
decode — not the Ghidra listing).

This pass was not a re-audit of the refutations. It answered three questions
the package leaves as "in progress / not cleared":

## 1. The aio results-record kernel-pointer disclosure is REAL but DEAD-GATED

`LEAKS.md` §2 claims: "sys_aio_multi_delete and sys_aio_multi_wait copy
`*(td+0x390)` — a raw kernel address — into the user results array
(0x805b8ae4–0x805b8aeb)". I decoded all three handlers' record-copies
byte-exact. The record is **24 bytes per id**, written identically in all
three of 662/663/664:

```
662 multi_delete (0xffffffff805b8a60–b02):
  805b8ae4  mov rax,[r14+0x18]      ; r14 = child, +0x18 = job
  805b8ae8  mov rax,[rax]           ; job+0x00 = td pointer (RAW KERNEL PTR)
  805b8aeb  mov [rdi + rcx*8 + 8],rax   ; -> user results[i]+0x08 (UNSANITIZED)
  805b8af0  mov rax,[r14+0x10]      ; aiocb
  805b8af7  sar rdx,4 / xor         ; obfuscated token
  805b8afe  mov [rdi + rcx*8 + 0x10],rdx  ; -> results[i]+0x10

663 multi_wait (0xffffffff805b94f4–951e): same record at +0x08:
  805b9503  mov rax,[r12+0x18]      ; r12 = child
  805b9508  mov rax,[rax]           ; job+0x00
  805b950b  mov [rdx-8],rax         ; -> user record +0x08 (RAW KERNEL PTR)
  805b950f  mov rax,[r12+0x10]; sar rcx,4; xor rcx,rax
  805b951e  mov [rdx],rcx           ; -> +0x10 token

664 multi_poll (0xffffffff805ba88c–8b6): identical shape at +0x08:
  805ba896  mov rax,[r12+0x18]; mov rax,[rax]
  805ba89e  mov [rsi + rcx*8 + 8],rax      ; RAW KERNEL PTR -> user
  805ba8a3  ... sar rdx,4; xor rdx,rax
  805ba8b2  mov [rsi + rcx*8 + 0x10],rdx
```

**All three copies sit behind the same runtime gate** (663 example at
0x805b94e3):

```
  call 0xffffffff80d2f940     ; the debug/KABI predicate
  test eax,eax
  setne al
  and   al, byte ptr [rbx+0x18]
  cmp   al,1
  jne   -> skip the record copy entirely
```

`FUN_80d2f940` decoded fresh (0xffffffff80d2f940):
```
  mov ecx,[rip+0xdec4c2]      ; g = 0xffffffff81b1be0c
  mov eax,1
  cmp ecx,3 ; je -> return 1
  mov ecx,[rip+0xdec4b2]      ; same global (same target: 0x81b1be0c)
  xor eax,eax
  cmp ecx,4 ; sete al         ; return (g == 4)
  ret
```

Both disp32 decode to the **same global** (`0xffffffff81b1be0c`), which is in
the second LOAD (PF_R, read-only). Its **baked initial value is `1`** (bytes at
file offset 0x190500C read: `01000000`), so the predicate returns **0** and
every record-copy runs **dead** on the shipped build. The audit's "return 0"
claim was right in effect; the mechanism is more precise than it states:
it is a **config-table enum gate** (1 = off; 3 or 4 = on), not a stub function.

**Consequence:** the one statically-confirmed raw-kernel-pointer disclosure in
the 65-syscall surface cannot fire on this image. It is not a partial-guard or
a TableOverride; it is an off-by-default enum in read-only data with no writer
found in the audited range. Dynamic confirmation still worth one cheap probe:
after a 663 wait with rv=0/states=3, dump states+8..+16 and expect
zero/sentinel (this will also tip the 460a "states=0x3 dword-only" blind spot).
Probe file: `probes/phase24_jail_pfs/p894_aio_record_dump.lua`.

## 2. The audit's "in progress" package 9 + async candidate list close cleanly

Cross-checked every ranked candidate against its refutation:

| rank | candidate | where refuted | status |
|---|---|---|---|
| 1 | aio 662 free-before-unlink vs 664/666/663 | P3 §2 + HUNT_MATRIX SECOND CORRECTION; xref-proven: 0x805b8d51's put is only reached from the seq-mismatch branch; the match path holds the slot `rw` write lock across all four frees | closed |
| 2 | evf/osem 539/550 teardown | P3 §3; `id_lookup_xlock` returns with slot mutex held, `id_object_put` = unlock, release-before-free order verified | closed |
| 3 | 675 reserve_2mb_page | HUNT_MATRIX P2 rank 3 + P3 §5; budget word `0x82fa0008` never nonzero in the image | closed |
| 4 | 670 aio_init | P3 §4/§5; tunables gated by `base+0x4a0` state machine, frozen mid-transfer | closed |
| 5 | 657 blockpool_batch | HUNT_MATRIX P2 rank 5 + P3 §5; stride hard-coded +0x20, no user-controlled cursor | closed (DoS-only) |
| 6 | 625 opmc_set_hw ops 16/20 | P3 §5; no memory op in any op | closed (panic-only) |
| + | segmented-IO stale `thread+0x7c` flag → premature MB+0x4=0 publishes | P3 "Final verdict on the segmented path — REFUTED" via credit-vs-byte accounting; count ≥ 2 and the error CAS gated by `split+0x4c`, no un-spliced state-3 path | closed |
| + | dynlib_get_list `<=` off-by-one | OOB_R5 5e "CONFIRMED defect, race-only, out of scope"; four counted writers each glued to the list mutation under ctx lock | closed (race-gated) |
| side | 556 osem_cancel stale arg | P3 §6; copyout validates caller's own range; 4-byte self-write | inert |
| side | allocators/leaks | LEAKS all: allocations M_ZERO, static slot invariant fails closed | closed |

Nothing in the package carries an unrefuted memory-corruption primitive.

## 3. What the package leaves OPEN (and what still needs the hardware)

- `p894` record-dump (above): expected zero — banked as the closing dynamic
  step for the disclosure gate.
- The **2.36 MB withheld zone** (K1422G; SBL/AuthMgr/Tmr internals) is absent
  from `kernel_1422.elf`'s coverage of the audit (the audit only ran against
  the mapped sections). No new static read can replace the missing bytes.
- `sys_ktimer_create`, `netcontrol` per-op minimums — listed "not cleared" in
  OOB_R5's honest-gaps, but copies are fixed-length (0x50/0xa0) and every
  handler-visible alloc is M_ZERO; both amounts declared closed by the P2 pass
  that the gap note summarizes. Re-opening requires a new mechanism, not the
  same sweep.
- `#674 virtual_query_all` shared-path recap was cleared on device by
  P825/P825V2 (vm-map gate + pid-registry refuted) — carried into this
  review from the campaign ledger, not from this package.

## Bottom line

Three passes of the 65-syscall surface come out **zero confirmed corruption,
one real-but-gated disclosure (this review: mechanism decoded, gate location
and baked value verified)**. The kernel-rw lead from this package is the
pair (a) gated-off record copy — worth one dynamic closing probe, and
(b) the missing 2.36 MB zone — only a fuller kernel dump closes it. The
p894 probe is written (`--save` compatible, CRASH_CLASS LOW) and is the
first thing to send after the vehicle relaunch.
