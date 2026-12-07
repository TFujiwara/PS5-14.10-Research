# Launch instructions — p921 Kernelkatio v22.15c Starter Kit + p553 tier-1 companion
## Date 2026-12-07
## Operator: benchmark owner, PS5 14.23 retail, SWRR digital un-installed, backbone bench running
## Bench dir: `E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\tools\browser_runner\serve.py`

---

## WHAT'S SERVED (already banked with hub installed at L319 in serve.py)

URL root: **`http://192.168.0.49:443`** (serve.py's normal HTTPS DNS-hijack lane)

| URL path | What it is | What we're looking for |
|---|---|---|
| `/p921_kernelkatio_starterkit.html` | Kernelkatio v22.15c StarterKit — canvas UAF with 64 ArrayBuffers spray (size-ladder 64 / 128 / 256 / 512 / 1024 / 2048 / 4096 bytes, auto-paginates via `?idx=N`) | Readback of `view[0]` as Uint32Array — if anything NOT `0x41414141` and NOT `0x00000000` shows up, that's a **positive kernel-leak signal** ⭐ |
| `/p553_cve_2026_43720_public_poc_share.html` | full CVE-2026-43720 PoC reference (bench's own banked shape) — our own Tier-1 bench written for SDK/PoC sharing with scene-testers, Weapon: bcreates the Canvas UAF alias + runs the bmeasurement | Confirms p553 works on 14.23 device — 21/21 |
| `/p884_error_stack.html` | benchmark control — Error().stack deep-ret from Canvas UAF paths; already banked as sanitized on 14.23 | control; no new info; do not run again unless stacking |
| `index.html` (the root hub landing page) | 3-link index that lists the three bench files above for the bench operator to click on device |

---

## LAUNCH COMMANDS (Windows PowerShell, one terminal at a time)

Open **one terminal** (PowerShell) at the bench directory:

```powershell
cd E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\tools\browser_runner
python -X utf8 serve.py
```

**This launches two pieces running in parallel in the same script**:
- HTTPS server on port **443** (manual DNS-hijack route)
- UDP DNS listener on port **53** (LAN DNS for the DNS-hijack)

Note: *Windows Dnscache (Dnscache service) binds UDP 53 on `127.0.0.1`*
by default, but our `serve.py` binds on the **LAN IP** (192.168.0.70),
so there is no conflict — the bind test confirms `LAN-53 bind: OK`.

---

## ON THE PS5 SIDE — Interactive Setup Steps

**Step 1: Re-boot the PS5 into Safe DNS / update-block mode.**
With our 3-layer update-block (already banked at
`docs/UPDATE_BLOCK_LAYERS_20261207.md`), the update PUP was cleared from
the internal SSD and the DNS handler is active.

**Step 2: Change the PS5's DNS primary to the PC IP shown in the
serve.py console window** (`192.168.0.49` if you're running the server
on the bench PC; the console output will show it).

- Settings → Network → Settings → Set Up Internet Connection
- → choose the connection → Advanced Settings
- → DNS Settings: **Manual**
- → Primary DNS:  `192.168.0.49`
- → Secondary DNS: leave empty or same value
- → leave MTU / Proxy at default
- → save + reconnect

**Step 3: Open the User's Guide browser.**

The PS5 browser will hijack `manuals.playstation.net` and send the
browser to the URL root above (`serve.py's HTTPS port 443` landing),
which is our 3-tab index.

**Step 4: Click `Kernelkatio v22.15c payload`** — the size ladder will
auto-run, and each size class auto-paginates to the next test via
`window.location.href = "?idx=N+1"` — **so one console tap drives all 7
size classes automatically**, beaconing each stage.

---

## BEACONS THE CONSOLE WILL SEND (grab from the operator's PC terminal)

| beacon | what it means |
|---|---|
| `p921-BOOT` | page loaded, beacon law armed |
| `p921-SIZE` | `current size idx=N targetBytes=X` |
| `p921-TRIGGER` | canvas trigger built |
| `p921-SPRAY` | 64 ArrayBuffers sprayed with marker 0x41414141 |
| `p921-CANARY` | 64 JS objects armed with canary 0x1337 |
| `p921-STATE` | canvas ctx state manipulated (lineWidth + scale) |
| **`p921-READBACK`** | **THE CRITICAL BEACON — what was read back from view[0]** |
| **`p921-JACKPOT`** | ⭐ **only appears if the readback surprises** — a positive kernel-pointer signal |
| `p921-FAIL` | readback as expected (`0x41414141` or `0x0`) — continue to next size class |
| `p921-ERR` | script error (unusual — bank it too) |

Auto-paginate: each failed size class triggers `window.location.href =
"?idx=N+1"` — the browser reloads potponed, 64 ArrayBuffers re-spray at
the **next size class**, and the readback beacon fires again. **One
driver page load can carry all 7 size classes** up to 4096.

---

## OPERATOR ACTION SUMMARY

1. Open the bench terminal in one window.
2. Run: `python -X utf8 serve.py` from `tools/browser_runner/`
3. Wait 5 seconds for the banner `PS5 Primary DNS: 192.168.0.49` etc.
4. On the PS5, change the DNS to the IP shown, reopen the User's Guide,
   and navigate to the served index
5. Click `Kernelkatio v22.15c Starterkit` to run the bench-serviced
   version of his payload (bench-harness version, with our beacon law)
6. On device: 7 size classes run automatically, referencing your bench
   history
7. Copy the beacon output / screenshot back to the bench and paste into
   the conversation **here** so we can bank a `P921` row. If the
   readback is anything other than `0x41414141` or `0x0` — **that is a
   real positive **kernel-pointer signal** we want to inspect**.

## IF SERVE.PY REFUSES TO BIND PORT 443/53

- If **port 53 UDP** fails to bind on LAN `192.168.0.49` — the Windows
  `Dnscache` service may be bound to the LAN IP. Stop it coolantantly
  with:
  ```
  Stop-Service -Name Dnscache
  ```
  … then start `serve.py` again. Start it back up afterwards
  (`Start-Service -Name Dnscache`).

- If **port 443 HTTPS** fails to bind — another browser-side server is
  running on that port. Kill the other `serve.py` instance first
  (`Get-Process python | Stop-Process -Force`).

## NEXT PROBES AFTER THIS

**If p921 readback does NOT show a positive leak signal (expected
result per the bench law):** we close out Kernelkatio's v22.15c with an
on-device M-grade row and move to the next Tier-1 probe on the bench
queue: **p920** (CVE-2026-313577 iterateClients) or
**B1 BigUint64Array 43720-companion probe (the only JS-native route
through MXCSR DAZ)**.
