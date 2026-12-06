# PS5 14.22/14.23 — Discord-ready status (single message, prepared 2026-12-06)

## Bench source: TFujiwara/PS5-14.10-Research (134 device grades committed)
Operator-visible tree: 40+ WebKit probes on 14.23, 65-syscall 3-pass clean on 14.22, KASLR fault-oracle full sweep, CVE classification, one 130 MB dense kernel image mapped per boot. Objective: userland→kernel RW→hypervisor bypass. Current: kernel RW not obtained inline.

---

# 14.23 FENCE MAP (8 boots, all bench-side)

| sys | 14.23 behavior |
|-----|---|
| 455 thr_new | Kills loader in every shape tested (p914 ×7) |
| 477 mmap fresh region | Succeeds, but ANY mem-lib read/write kills the process (p899-p906 ×6) |
| 477 + sys 624 | +5 canonical delta preserved (kernel records it in the log, p909/p911) |
| 547 query_memory_protection | -1 (previously full-struct) — hardened |
| 572 / 573 / 674 | -1 for all shapes (p902/p908) |
| 473 mincore | -1 on 14.23 (it used to return bitmap on 14.10, p912) |
| 624 timestamp | Works; only mmap touches it (p915 fingerprint) |
| sys 637 | Inert write / not exploitable (confirmed in 123a/339a/340a probes — Oct 2026; not the kuzi "bypass") |
| sysent 677-820 | 144 consecutive -1 (p896), no new surface; kernel image is 130 MB dense with no holes (p895) |
| p898 gadget catalog | 10 gadget families verified live on 14.23 loader (matching RVAs) |

---

# CVE reachability on 14.23 WebKit 616.1.27.211.1

| CVE | Status | Why |
|---|---|---|
| CVE-2026-43720 Canvas UAF | **ACTIVE** — alias / bidirectional write | 21/21 cross-firm; only numeric state fields + save/restore through stale wrapper |
| CVE-2026-112637 measureText FontProxy | ✗ 4 shapes measured, bit-identical determinism, w=6/6/6 | fork carries a `316606.666` backport (safari-7625 branch) |
| CVE-2026-113897 BroadcastChannel + WebCodecs | ✗ unreachable | WebCodecs 6/6 APIs stripped (p886) |
| CVE-2026-113901 WebRTC | ✗ unreachable | WebRTC 8/8 APIs stripped (p889) |
| CVE-2026-112697 CSSStyleSheet cross-doc | ✗ guarded | NEW fork guard `NotAllowedError: Sheet constructor document doesn't match` (p917) |
| CVE-2026-112640 FontCascadeFonts non-worker | p918 driven, no crash | row banked |
| CVE-2026-313577 iterateClients | p920 pending | driver not yet run |
| beginLayer MaxSaveCount (W38) | ✗ beginLayer undefined (p885) | canvas-layers compiled out |
| Kernelkatio 46341 canvas | ✗ placeholder code, Uint8ClampedArray bound-checked | no real primitive |
| YarP2JB kqueueex | range-out 9.00-12.70 | doesn't transfer to 14.x |

---

# Harness actions on 14.23 / 14.22

- Live URL: `http://192.168.1.70:9026` (browser beacon), server setup `tools/browser_runner/serve.py`
- Lua loader beacon: TCP `192.168.1.37:9026`
- Status "alive": `PID 377 = 14.23 fork`, every captured run cross-checked
- Kernelkatio v8 pointer claim cross-audited — 3/3 "pointers" land inside the audited 14.22 R-X text LOAD but cluster around the **static** link base (`0xffffffff80210000`), not the KASLR-randomized live base. BreadJS acknowledges the reading came from a `memory dump`, i.e., external tooling, not a JS primitive.
- Kernelkatio v9/v10/v11 concept targets are correct but the method is the wrong lane on this fork: `JSArrayBufferView::m_vector` is a **`CagedBarrierPtr<Gigacage::Primitive>`** — any write is re-masked into 32 GB cage and never escapes; their backward-sweep will always stay inside the cage. p600 measured 24,576 scans of butterfly corruption = ZERO. p613 saw zero ABs crossing into HashTable.
- Full-64-bit BigUint64Array read is the only JS-native way through MXCSR DAZ.

---

# THE REMAINING PATHS (ranked by P(kernel-rw))

```
1. Luac0re 2.0 second userland via Star Wars Racer Revenge CUSA03474/92
   + p2jb kernel-stage via that lane
   — bypasses the 4 kernel fence models measured on this bench
   — external; needs the operator to own the game to deploy
2. CVE-2026-313577 iterateClients (p920 pending)  - MEDIUM
3. BigUint64Array probe through the 43720 alias neighborhood
   — only JS-native route that bypasses MXCSR DAZ - MEDIUM
4. CVE-2026-112640 FontCascadeFonts non-worker (p918 already driven, no crash)
5. 14.23 kernel dump (>=130 MB required; 14.22 audit only covered 45.4 MB of 102)
   — external, banked as the material unlock
6. Scene release ETA Jan-1 (Jordy)
   — external
```

---

# STATUS

**Bench healthful, complete to the reached fences.** Kernel RW not achieved inline.
Two external-material items remain the unlock (14.23 kernel dump, scene release Jan-1). 134 ledger rows device-grade on 14.22/14.23 with a working cross-firm CVE-2026-43720 alias chain, complete UX docs, and a 130 MB understand of the 14.23 kernel shape per boot.

Deliverables: probe captures in `results/`, docs in `docs/`, ledger in `results/INDEX.md`, beacon log at `tools/browser_runner/beacon_logs`, runbook at `docs/HARDWARE_SESSION_RUNBOOK_13_60.md`.

Full details at `github.com/TFujiwara/PS5-14.10-Research` (cross-reference lineage with pastawithpesto, TUFF, Kernelkatio, kuzi, YarP2JB, Yarkatio, and peers).
