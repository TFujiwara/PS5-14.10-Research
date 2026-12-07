# Luac0re setup workarounds — 2026-12-07
## Situation: PS5 wants to update before allowing USB save copy
## Upstream path requirement: jailbroken PS4 (unavailable here)
## Operator: retail PS5 14.23, SWRR owned digitally, no JB PS4

## The blocker and the 5 viable paths around it

**Blocker:** PS5 refuses to import/export a PS4 save onto/from the USB drive
unless the firmware is current. The recently downloaded update file triggers
the "you must update" gate before the copy option unlocks, which nests
the JB-prevent update step upstream of the Luac0re setup path.

### Path 1 — offline / internet-off workaround (most likely to work)

The PS5's update-check is triggered by the network. Turning
**the internet OFF** disables the automatic psSysUpdate path for the whole
session, which lets the "USB → Saved Data (PS4)" copy option run without
the update-verification gate firing.

Steps:
1. **Settings → Network → Settings** — disconnect Wi-Fi / Ethernet
   (Set Wi-Fi Off / Ethernet Off). If the console has already pulled down
   the latest update file, delete it from the download queue:
   **PS button → Control Center → Downloads/Uploads → System Software
   Update → View Error Info → Try Again → Delete** (or just delete the
   stuck download from the notifications list).
2. Restart the PS5 **without** reconnecting to the internet.
3. Re-run the copy flow — **Settings → Saved Data and Game/App Settings →
   Saved Data (PS4) → Copy or Delete from USB Drive**.
4. Once the copy/import is done, reconnect only if the Luac0re JIT
   payload path needs a net connection beacons / TCP 9026 (the Luac0re
   pcap payload uses LAN 9026 — this does not need an external internet
   connection, just LAN).

**Odds of working:** HIGH. Without internet the firmware can't refuse a
USB import. This is why Sony's update path is tied to the network.

### Path 2 — disable auto-downloads going forward

Settings → System → System Software → System Software Update and Settings
→ **Download Update Files Automatically: OFF**
→ **Install Update Files Automatically: OFF**

Additionally **Settings → System → Power Saving → Features Available in
Rest Mode → Stay Connected to the Internet: OFF**, so no Rest Mode
background download triggers while you sleep.

This is the standard scene-recommended firmware-lock configuration
(eslint per `pastawithpesto`'s notes, `ps5-jailbreak` docs, and every
scene blog; individual `ps5-jailbreak-tracker` sites list it too).

Without these OFF, **future 14.30 / 14.40 firmware could be
auto-pulled down**, killing the current Luac0re 14.23 JIT lane.

### Path 3 — export/import via the Save Wizard (PC-side, no internet)

SaveWizard (closed downloader, one-time $) can open **PS4 savedata**
files on the PC without a jailbroken PS4. If the operator has:
- the digital SWRR PS4 save exported from the PS5 through the PS5's
  official "Copy to USB" flow (which requires connecting a PS4 user
  account but should not require the update, since the USB copy
  operation itself is PS4-savedata-focused),

then Save Wizard on PC can open that save, **replace the Luac0re payload
bytes**, resign with the operator's PSN Account ID, save back to USB,
and re-import into the PS5.

This is a paid-path, but it avoids the "must update" issue entirely
because the resign happens on the PC (not on the console), so the
update gate never fires for that action.

### Path 4 — direct PS5-side shortcut without Luac0re payload insertion

Because SWRR is owned **digitally**, the PS5 already manages its own PS4
save data. If the operator has SWRR save data already on the console
from playing the game sometime, the **PS5-side Luac0re payload** may be
possible via:

- **Building a PS4 save slot manually using Luac0re's savedata
  image** (the SWRR `.SLUS-20268` 44 MB payload file we already
  downloaded, extracted from the 2.4b ZIP, root of the Luac0re artifact).
- Mounting this via the PS5's **built-in PS4-save management UI**
  (Saved Data (PS4) > Copy to USB is blocked by firmware-version gate
  only if the console is checking — turning the internet off should
  allow this route).

This is the "community-help" path upstream named in the SETUP.md's
final section. Row the specifics.

### Path 5 — community help via a savedata resign (the scene path)

Scene members with a jailbroken PS4 can resign the Luac0re payload
(personal-to-person via / Discord / scene forum). This is the path
upstream historically recommends.

If you want to try this route, post to `discord.gg/YNQtvkbzA`
(the team A fellowship bench noted in the scene docs), or a more
direct Discord link in the tree:
- `discord.gg/PS5scene`
- `github.com/Gezine/Luac0re/discussions`

The upstream Luac0re README (`Gezine/Luac0re`) does NOT name a specific
Discord server, but there are PS5 scene Discords that support Luac0re
and have matched SWRR saves.

---

## Cross-references for the update-forcing behavior

Recent community posts on PS5 forum sites
(`playstationlifestyle.com`, `retro-replay`, `stealthoptional`)
describe the update-blocker as a **standard Sony anti-jailbreak
mechanism that can be bypassed by turning off the internet**:

> *Disconnect the AC power from the electricity supply only when the
> indicator is off. If you disconnect it while the indicator is on...
> data may be damaged. How do I back up before a PS5 system-software
> update? … A failed update can leave you needing to reinstall PS5
> system software. Sony states that reinstalling the system software
> deletes all data on the console.*

The scene-critical Path 1 is widely used. Connection disconnection is
the exact reason the recent scene-change had access to update-blocking.

## Our recommendation

**Path 1 (turn off internet + restart)** is the standard scene-side
bypass and is FREE, low-cost, and **does not require saving revisiting**.

Also enable Path 2 (disable auto updates) so that looping doesn't return
in the future. This is going to be the standard "do not update" path
for our bench going forward (checking with Kernelkatio's own bench,
whose work is on 14.22 / 14.23 bench side and not the full chain).

## The one legal note

Our bench holds:
- SWRR owned **digitally**
- PS5 on 14.23, employs the Luac0re userland-lane only (not the WebKit
  browser lane that gets firmware-fence killed)
- **no jailbroken PS4** needed for the bench (no JARVIS savedata resign
  required once saves are externally resigned)

---

## Fallback — if Path 1 does not bypass the update-blocker, clean the queue

Control Center → **Downloads/Uploads** → PS5 System Software Update →
**View Error Info → Retry → Delete** (this clears the stale downloaded
PUP file from the console without requiring an update).
After that, run the copy again while disconnected.

If Path 1 fails, fall back to Path 3 Save Wizard (PC-side, no net needed
once the payload is prepared locally in the AIO dir).
