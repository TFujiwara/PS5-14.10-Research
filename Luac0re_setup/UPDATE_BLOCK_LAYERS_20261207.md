# Block PS5 updates — definitive setup (pre-Luac0re launch)
## Date 2026-12-07 · Applied before SWRR / Luac0re first run
## Source: official scene DNS + upstream Luac0re setup + bench data

══════════════════════════════════════════════════════════════════════

## GOAL

Stop Sony from re-downloading the 14.30 / 14.40 update PUP once the
operator's console is back online — without killing the LAN beacon path
that Luac0re needs (port 9026 to the PC at `192.168.0.49`),
and without killing external internet access for any future scene tooling.

## THREE-LAYER DEFENSE (all three must be active)

### LAYER 1 — Manual DNS on the PS5 (blocks the lookup at the console itself)

1. Settings → Network
2. **Settings** (gear icon)
3. **Set Up Internet Connection** → choose the network currently in use
4. Press **Options** → **Advanced Settings**
5. Set **DNS Settings: Manual**
6. **Primary DNS:** `165.227.83.145`  (Al-Azif's mirror, still reachable)
7. **Secondary DNS:** `62.210.38.117` (Nomadic, scene DNS, no log)
8. MTU — leave default
9. Proxy — Do Not Use

Save and reconnect. Test with **Settings → System → System Software →
System Software Update and Settings**:
- before: "Update Available" showed 14.40 pending
- after:  the option should read "Error has occurred" or
  "Cannot obtain update info" — that's the DNS block doing its job.

### LAYER 2 — Disable all auto-update switches

Regardless of DNS, **turn OFF auto-fetch/install** so even a DNS outage
doesn't pull the 14.40:

```
Settings → System → System Software → System Software Update and Settings
  • Download Update Files Automatically  → OFF
  • Install Update Files Automatically   → OFF

Settings → Saved Data and Game/App Settings → Automatic Updates
  • Auto-Download                → OFF
  • Auto-Install in Rest Mode    → OFF

Settings → System → Power Saving → Features Available in Rest Mode
  • Stay Connected to the Internet      → OFF
```

Setting the **"Stay Connected" OFF** also blocks PS5 "silent"
network fetch during Rest Mode. This is the safe final posture
(scene-common, cross-verified across the `ps5-jb-tracker.vercel.app`
recommended bench).

### LAYER 3 — Block the update servers at the ROUTER level (belt-and-suspenders)

If the operator's router supports host-block / OpenWRT / Pi-hole rules,
add these domains as 0.0.0.0 (from `ps5-dns-block` public hosts list):

```
update.playstation.net
ps5.update.playstation.net
dau01.ps5.update.playstation.net
dbr01.ps5.update.playstation.net
dcn01.ps5.update.playstation.net
deu01.ps5.update.playstation.net
dhk01.ps5.update.playstation.net
djp01.ps5.update.playstation.net
dkr01.ps5.update.playstation.net
dmx01.ps5.update.playstation.net
dru01.ps5.update.playstation.net
dsa01.ps5.update.playstation.net
dtw01.ps5.update.playstation.net
duk01.ps5.update.playstation.net
dus01.ps5.update.playstation.net
fau01.ps5.update.playstation.net
fbr01.ps5.update.playstation.net
fcn01.ps5.update.playstation.net
feu01.ps5.update.playstation.net
fhk01.ps5.update.playstation.net
fjp01.ps5.update.playstation.net
fkr01.ps5.update.playstation.net
fmx01.ps5.update.playstation.net
fru01.ps5.update.playstation.net
fsa01.ps5.update.playstation.net
ftw01.ps5.update.playstation.net
fuk01.ps5.update.playstation.net
fus01.ps5.update.playstation.net
hau01.ps5.update.playstation.net
hbr01.ps5.update.playstation.net
hcn01.ps5.update.playstation.net
heu01.ps5.update.playstation.net
hhk01.ps5.update.playstation.net
hjp01.ps5.update.playstation.net
hkr01.ps5.update.playstation.net
hmx01.ps5.update.playstation.net
hru01.ps5.update.playstation.net
hsa01.ps5.update.playstation.net
htw01.ps5.update.playstation.net
huk01.ps5.update.playstation.net
hus01.ps5.update.playstation.net
sgst.prod.dl.playstation.net
gs2.ww.prod.dl.playstation.net
```

Do NOT block:
- `manuals.playstation.net` (our bench DNS hijack target)
- `*.psn.playstation.net` (needed for Luac0re's beacon if we want
  internet LAN host)
- `*.dl.playstation.net` — some PS game delivery traffic; blocking may
  kill SWRR's own content delivery

══════════════════════════════════════════════════════════════════════

## THE ISSUE WE ARE WORKING AROUND

Scene reported `disc.gg/YNQtvkbzA` / `ps5-jb-tracker` route: even when
the console shows "Up to date", auto-downloads still fire because the
PS5 firmware "**update available**" state comes from a
`*.ps5.update.playstation.net` domain probe. Once that probe returns a
"newer version 14.30/14.40 exists" answer, the console tries to fetch
the PUP. The DNS block returns NXDOMAIN on those hosts so the
"update available" prompt never fires.

Al-Azif's public DNS 165.227.83.145 and 192.241.221.79 are the two main
scene-maintained update-block DNS servers; they're still reachable.

## Secondary DNS from SCENE: 62.210.38.117 (Nomadic)
Nomadic's is a redundant DNS which is a 100% trusted member of the
scene — also supports PS4 routes and PS5 jailbreak lane.

## Alternative DNS (45.56.67.85) if both of the above fail

Set the DNS both on the primary and secondary as one of the above; if
one doesn't work for your ISP, swap them.

══════════════════════════════════════════════════════════════════════

## CONFIGURATION CHECK (the "How do I know it worked" test)

Once the DNS is set and auto-updates are OFF:

```
Settings → System → System Software → System Software Update and Settings
  Expected result:
    EITHER  "Up to date"                       ✓ (current)
    OR      an error icon / "cannot connect"   ✓ (DNS blocked — this is fine)
    ❌      "Update Available"                 ✗ — the DNS isn't blocking
```

If you still see "Update Available" it means the DNS redirect didn't
take — re-do the manual DNS re-entry. If both fail, fall back to
turning the **Stay Connected to the Internet** OFF (which costs you
internet access on the PS5 but guarantees no auto-update).

══════════════════════════════════════════════════════════════════════

## WHY I'M TELLING YOU TO DO THIS *AND NOT* JUST PULLING THE NETWORK

The WebKit `LAN beacons` (bench browser-side, DNS-hijack on
`manuals.playstation.net`) need a **LAN-only** route. Our bench wrote
`tools/browser_runner/serve.py` to serve at 192.168.0.70 with the
DNS-hijack of `manuals.playstation.net`; the Luac0re lane uses the same
local-network route at port 9026 to the PC.

If the PS5 is **fully offline**, both lanes die. That's why DNS-block +
auto-updates OFF is better than just "internet off": you can still keep
the local-LAN path alive while blocking only the Sony update-check/CDN
finances.

## OTHER ROUTES THE SCENE USES (reference)

| approach | what it does |
|---|---|
| Pi-hole on home router | blocks `*.update.playstation.net` + `*.ps5.update.playstation.net` |
| OpenWRT firewall (`luci-app-ps5block`) | nftables rules, table `inet ps5block`; priority -170 |
| Manual DNS blocked by Cloudflare/NextDNS | lets you filter via a managed block list |
| Nomadic DNS | secondary, scene-maintained |
| Mini-router / Raspberry Pi as dedicated DNS blocker | isolates the PS5's network |
| etaHEN Update Blocker (JB PS5 only) | not available for us (only on jb, not on retail) |

══════════════════════════════════════════════════════════════════════

## AFTER CONFIGURATION, RUN Luac0re

Now the console is safe:
1. Boot the PS5 normally
2. Start SWRR → **OPTIONS → HALL OF FAME** → Luac0re banner appears
3. Luac0re exposes **port 9026** for beacon over LAN
4. Our PC-side `send_probe.py --ip 192.168.0.49 --save ...` works as
   normal across the LAN
5. The 4-kernel-fence bypass test runs inside Luac0re, not WebKit,
   so it bypasses the whole kernel-fence map we banked offline
6. Run `p913_luac0re_getpid.lua` — first device-grade fingerprint
7. Then the 4-fence bypass — this is the second-userland achievement
   that may break open our stage-6 → 7 stall

## If the local Luac0re update-blocker setup stops working later

- Log it, note the date/time, revert to offline console
- Bring the console fully offline again
- Re-apply the DNS block settings from this doc

## What we should also OFF

- **Location Service**:  Settings → Location / Data You Provide — Off
- **Telemetry**: Settings → Users and Accounts → Privacy Settings → Off
- Extended the Luac0re threat level: with all OFF, Luac0re's "no kernel
  exploit required" statement holds.
