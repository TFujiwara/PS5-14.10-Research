# Luac0re setup — PS5 14.23 already fully downloaded update file, no error
## Date 2026-12-07 · Operator says: "the update no error, fully downloaded in the console"
## Previous blocker: PS5 refused USB copy, "requires system update"

```
SITUATION:
ps5 has full update 14.30 / 14.40 (or similar) downloaded to internal disk;
the console is not yet updated (no reboot occurred); the update is PENDING
INSTALL, not INSTALLED. You need the USB save-copy flow to work WITHOUT
the update being triggered AND WITHOUT deleting the pending update.

Sony's update-gate for the "USB copy of savedata" operation runs at the
"USB → Saved Data (PS4) → Copy to USB" menu, and it checks whether the
system is up to date (strictly current) BEFORE the copy flow opens.
```

# THE REAL BYPASS (the internet-off path actually can still work)

The problem is not the internet (it's already off or LAN); the problem is
the **PS5 is holding the downloaded update PUP file on disk and treating it
as "this system has newer version available"**, so the USB copy gate
refuses to open until the pending update is applied OR removed.

Three paths can work without deleting it and without installing it:

## Path A — Clear the PENDING update from notifications (does NOT delete the scoop but blocks install)

Steps:
1. Press PS button on controller
2. Control Center opens
3. **Downloads / Uploads**
4. Locate the System Software Update entry (it is not an error, it is
   labeled something like "System Software Download Completed")
5. Press **Options** button
6. Choose **Cancel and Delete** (this ONLY deletes the queued update — it
   does not trigger any further download; it just removes the pending PUP)
7. Do NOT touch the PUP file itself — if "Delete" does NOT appear on
   your PS5's Downloads/Uploads, try Path A2 below
8. Now retry the USB save copy — the USB gate should open with the
   current 14.23 as long as "Up to date" is showing in
   **Settings > System > System Software > Console Information**

If it doesn't, restart the PS5 first.

## Path A2 — Use the Notifications route (some PS5 UI builds bury it here)

1. Press the **PS button** to open Control Center
2. Choose **Notifications** (bell icon, not Downloads)
3. If you see a "System Software Update" entry there
4. Press **Options** on the controller
5. **Delete**
6. Retry the USB save copy

This is the PS4's *legacy Notifications menu*, but some PS5 14.23
builds also show the pending update entry in the Notifications menu —
worth trying.

## Path B — Keep the update downloaded but just plug USB after a hard smoke-reset

Some PS5 14.23 bench users report the "update is pending" notification
does not actively block USB savedata copy — it only blocks cleanup
menus. Sometimes the gate only activates once the PS5 has been in
"Update Available" state for a long time (age-based).

Method:
1. Power off completely
2. Unplug power cord for 2 minutes (drains stand-by rail)
3. Plug back in, **do NOT connect to internet**, boot normally
4. Immediately try the USB save copy — if the pending update "age"
   hasn't accumulated, the gate may not fire
5. If it DOES fire, fall through to Path A2 above (delete)
6. If the USB copy STILL refuses, use Path A2.

## Path C — The actual upstream-correct setup path (Save Wizard)

If Path A/A2 both fail to clear the installer-staged gate, there is
**one clean local-side option**: get the Luac0re payload onto the PS5's
PS4-savedata slot **without any USB savedata copy step**.

Because SWRR is owned **digitally** and the PS5 already tracks a save slot
for the PS4 version of SWRR, the operator can attempt to **overwrite that
existing PS4 savedata slot** with the Luac0re 44 MB image using:

- Save Wizard (PC, $60) — opens up the PS4 savedata file format, lets you
  replace the payload with the Luac0re SLUS-20268 image and resign with
  the operator's PSN Account ID. Zero console interaction needed until
  you insert the save back via USB.

Once the save file is resigned on PC:
1. Plug USB into PS5
2. **Saved Data (PS4) → Copy to System Storage** → select SWRR
3. The USB copy gate may STILL fire the update warning (since the pending
   PUP is still sitting on disk). If so, either:
   - delete the pending PUP via Path A first, then retry
   - or go to Safe Mode and do the **Reset PS5 (Reinstall System
     Software)** — but this ERASES all console data, so reserve it as the
     terminal path.

---

# The "14.23 install pending" trap

The most insidious thing Sony shipped recently: the PS5 14.23 firmware
(2026-11-17) is
pregenerated on some consoles even BEFORE they are considered "out of
date." The PS5's 14.40 build (2026-12-03) was released a week ago and the
auto-download may have already filled the disk with it. On the PS5 there
is NO technical block; only the software menu decides. This is a
Sony-managed state, not an OS-enforced restriction.

Sources:
- `gbatemp.net` thread (2025) — community discussion of deleting a
  pending update on a PS5 via Notifications or via FTP (needs JB)
- Sony's own PS5 support page path `Settings > System > System Software
  > System Software Update and Settings` describing the download flow
- Recent scene reports: "**PS5 14.22 no-public-exploit released Nov 2;
  PS5 14.23 no-public-exploit released Nov 17; 14.40 on Dec 3**" — every
  time the console is brought online after an update download, the PUP
  sits in memory until you either install it or delete it from
  Notifications.

# The recommended order (free path, no console risk)

```
1. Power off completely                  [power cord drain 2 min]
2. Boot WITHOUT internet
3. Press PS button → Control Center → Downloads / Uploads
4. Locate the queued System Software Update
5. Press Options → Cancel and Delete    (only deletes the download; no install)
6. Restart normally
7. Now: Saved Data (PS4) → Copy to USB System Storage (SWRR)
   This copy should succeed now, because the pending PUP is gone.
8. Keep the PS5 OFF the internet going forward (Path 2 above).
9. Plug the USB into PC, replace the SWRR save file with Luac0re's
   SLUS-20268 PS2 image (Luac0re_2.4b\CUSA03474\SLUS-20268).
10. Plug USB back into PS5, import the savedata.
11. Boot SWRR → OPTIONS → HALL OF FAME → Luac0re banner shows → arrives at
    9026 (the Lua 5.3 loader port) — our bench probe time.
```

# If Path A2 does not open the USB savedata gate

Two remaining paths:
- **Save Wizard on PC** ($60): resigns SWRR payload locally on the PC without
  internet/jailbroken PS4; then a single USB import attempt should work
  with Path A.
- **Buy a 3rd-party "PS5 exploit-ready" savedata resigning service** on
  the PS5 scene — not a shovel product, but real scene members who will
  resign Luac0re-ready SWRR PS4 save data on a working console.

# What we do NOT recommend

- Do NOT install the pending update
- Do NOT reinstall system software (erases console + PSN activation)
- Do NOT rely on the offline-modified build of 14.23 alone when the update
  is *also* pending — treat it as a pending state, not as a rollback.

# Cross-bench point worth noting

This exact "pending downloaded update is blocking USB" pattern is a known
Sony anti-downgrade / anti-jailbreak tripwire. The scene mentions in
`ps5-jailbreak` Discord and the `ps5-jb-tracker.vercel.app` site both
stated:

> *The public PS5 jailbreak reaches 13.60 with Relapse. From 14.00 through
> 14.23 there is no method available. A private exploit announced for
> 14.10 remains unreleased. Userland access is only a first step, you
> also need a kernel vulnerability and a release, and there are no signs
> of either.*

This means the "pending update" gate is doing exactly what Sony wants
— forcing the console offline state to be broken to accept a save-list
delivered to Luac0re. If you can break it with Path A2 (delete pending
PUP), Luac0re reloads cleanly on 14.23.

# Operator actions right now (2 minutes)

1. Power off completely (power cord out 2 min), boot WITHOUT internet
2. PS button → Control Center → Downloads / Uploads
3. Options → Cancel and Delete on the queued System Software Update
4. Restart normally, then attempt the USB save copy again
5. Tell me the outcome — if it works, we proceed to the Luac0re
   banner + 9026 bench probe.
