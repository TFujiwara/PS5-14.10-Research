# Kernel-image coverage audit — the real audit gap on 14.23 (2026-12-04)

Reconciles four numbers that had never been put on one page. All three source
files banked in this repo; all arithmetic re-derived this session.

## The numbers

| artifact | mapped VA extent | ELF-covered bytes | note |
|---|---|---|---|
| `kernel_1422.elf` (audited) | 45.4 MB | 45.4 MB (0xce0000 + 0xda5000 + 0x12dcc28 loads, va 0xffffffff80210000–0xffffffff82f72000) | the file the SYSCALLS audit ran over |
| 14.22 mapped image (fault oracle, prior boots) | 102 MB | — | CLAUDE.md "98 MB"/"102 MB" rows |
| 14.23 mapped image (this boot, 1199a/b) | **130 MB** | — | 0xFFFFFFFF90A00000–0xFFFFFFFF98BFFFFF, 2 MB-both-edges, slide +0x10A00000 |
| K1422G "withheld zone" | 2.36 MB | — | SBL/AuthMgr/Tmr named subset inside the not-in-ELF region |

## Reconciliation

```
14.22: mapped 102 MB, ELF-covered 45.4 MB  =>  56.6 MB of mapped kernel NOT in the ELF
14.23: mapped 130 MB, ELF-covered UNKNOWN  =>  nothing audited beyond what matches 14.22's 45.4 MB
Honest audit gap on 14.23  ≈ 130 − 45.4 = 84.6 MB  (image grew 28 MB boot-to-boot, too)
```

Practical implications:

1. **The "withheld 2.36 MB" framing understates the gap ~36×.** The 2.36 MB
   was only the *named* SBL/AuthMgr/Tmr slice. Boot-time-loaded drivers,
   the sched/worker image portions and any 14.23 additions all live in the
   84.6 MB that no dump in this repo covers.
2. **The `0xCC` hole is built-in, not a dump artifact.** kernel_text.bin
   (13.60) and kernel_1422.elf both carry ~2.3 MB of INT3 padding at
   0xffffffff80210000–0xffffffff80460000 (97.4% opcode-CC in that window in
   the *ELF itself*). Sony's loader patches over it at boot; the audited
   "text size" numbers must subtract it: real code ≈ 12.2 MB of the 14.6 MB
   13.60 text dump.
3. **The 14.23 image grew 28 MB over 14.22** (102→130). Without a 14.23 image
   we cannot say how the growth divides between custom-syscall blocks
   (auditable by sweep) and named-driver page fronts. Any sweep budget
   should assume the syscall-table may have moved and grown with it.

## What this changes operationally

- A future **14.23 kernel dump** must be sized for ≥130 MB mapped, not the
  102 MB any 14.22-era tooling assumed. The existing dump format
  (kernel_text.bin raw at va-base + 16) scales; the acquisition but-the-loop
  size does not.
- The **p893 Theory N closure** and the SYSCALLS review are unaffected —
  they were about the *audited* 45.4 MB, which is the portion that could
  still be swept with confidence.
- The **fault oracle is presence-only**, unchanged: 130 MB of *locations* on
  this boot, no content.

This note does not bank a new probe; it corrects the size of the statement
already in STATE/docs — the kernel-rw gate remains the same artifact (a
usable dump or a scene bug), but the *coverage* that a future dump must hit
was invisible until this arithmetic was written down.
