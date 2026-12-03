"""Write the B-plan doc: the kernel-side pivot state + the A-limitation
law (structural) — the two fronts, the blockers named exactly."""
import pathlib

OUT = pathlib.Path(r'E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\docs\STATE_A_B_PIVOT_20261203.md')

doc = """# 2026-12-03 — Front A/B pivot state (userland→kernel on 14.23)

## Front A (userland R/W escalation) — STRUCTURAL LIMIT reached

The Canvas2D UAF on 14.23 delivers the **p812 userland alias pair with
bidirectional state R/W** — but the channels are semantic-typed, per
p629 (14.10) + p816 (14.23), with the same law: **no raw pointer field
is reachable through any readable property**. The p629 CONCLUSION
("to escalate, a separate info-leak bug is required to obtain the
WebProcess text base") carries verbatim to 14.23 (p813/p816/p822/p823
confirmed: layout intact, semantic-typed, far-plane unshared,
resize re-allocates, farm negative).

Front A asset set banked today (12 rows):
  P682 (transfer 3/3), P812 (bidirectional R/W), P813 (field map =
  14.10 laws), P814 (semantic channel census), P815 (lineDash vector
  channel), P816 (state-cross merged), P817 (shared pixel backing),
  P818 (OOB calls survive, bytes don't), P819 (cross-row OOB R/W),
  P820 (bounds: 48KB linear, no bound at 65K), P821 (393KB backing
  full-addressable + far writes 65K), P821B/P822/P823 (negative
  crossover — far plane isolated).

**Front A resumes only with a second bug** (info-leak of a pointer
value into a JS-readable channel — the 14.10 FontFace walk chain was
that bug and does NOT transfer). Candidates for a future Front-A
resume: the p600 canvas-buffer reclaim line, the RAB p601/p608 path,
or a fresh WebKit bug hunt on the 14.23 branch.

## Front B (kernel-side) — the pivot

All in-tree kernel surfaces are measured/closed on this bench:
- AIO family: fully audited in-kernel (K1422A-J), race dead (N23b/N24b)
- SBL surfaces: authid service-ID filter layer (dive9, DCNCLOSE),
  no userland door (N12/N13)
- bit-62 credential gate: hard predicate, no bypass (K1422D)
- 2.36MB kernel .text withheld from the 14.22 dump (K1422G) — the
  SBL/AuthMgr/Tmr internals zone is unreadable from our assets
- kernel-rw on 14.23: requires either (a) the withheld-zone dump, or
  (b) an independent bug from the scene (ETA Jan-1 per Jordy claim)

**Front B is WAITING** on external material. The bench is fully
armed: sysent 14.22 baseline (690 entries), N15 postchecks, vehicle
live, xref tooling, capstone disasm pipeline.

## The 14.23 picture (single-line)

userland: R/W alias pair measured and banked. kernel: closed via
in-tree surfaces; the escalator needs an external info-leak (Front A)
or an external kernel bug (Front B). Both blockers are the same class:
an external input. The bench runs either the moment one lands.
"""

OUT.write_text(doc, encoding='utf-8')
print('written', OUT)
