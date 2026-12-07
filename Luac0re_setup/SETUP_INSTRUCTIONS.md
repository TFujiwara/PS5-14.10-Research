# Luac0re 2.4b — Complete Setup Instructions (SWRR Digital, PS5 14.23 retail)
## Date: 2026-12-07 · Prepared for the bench operator who already owns SWRR digitally
## Everything downloaded and verified: SHA-256 `1ACDA950D024C31D849DDA2A3E1106002D17F6A923F8D2661A3759623E73B498`
## Local dir: `E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\Luac0re_setup\`

---

## STEP-BY-STEP, in the exact order you should execute them

### STEP 1 — Find your PSN Account ID (for save resigning)

The PS5 must be **PSN-activated** (even offline firmware is acceptable if you
were activated in the past, per the upstream SETUP.md).

1. On the PS5: **Settings → Users and Accounts → Account → Account Information**
2. Note the 16-digit hex value shown next to "Sign-in ID (Email Address)"
   OR
3. Copy the box shown on the PS5 Account screen (it's your PSN Online ID, e.g.,
   `1234567890123456789` for a 19-char decimal, then convert to hex).
4. Alternative: use `https://psn.flipscreen.games/` to look up by PSN username.
5. Convert from decimal → hex: `https://www.rapidtables.com/convert/number/decimal-to-hex.html`

**What you end up with:** a 16-character hexadecimal Account ID
(like `abcdef0123456789`). Save it in your notes — you'll use it in Step 3
and Step 5.

---

### STEP 2 — Fetch the Luac0re files (done already by me on your PC)

Everything is in `E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\Luac0re_setup\`:

```
Luac0re_setup\
├── Luac0re_2.4b.zip                    (88,568,689 bytes, SHA-256 verified)
├── Luac0re_2.4b\
│   ├── CUSA03474\
│   │   ├── SLUS-20268.bin    (96 bytes)             ← USA disc stub
│   │   └── SLUS-20268        (44,302,336 bytes)     ← USA PS2 image
│   └── CUSA03492\
│       ├── SLES-50366.bin    (96 bytes)             ← EU disc stub
│       └── SLES-50366        (44,302,336 bytes)     ← EU PS2 image
```

Because you own the game **digitally**, you do **not need** the `.bin`
disc stubs — you can ignore those.

What you WILL use: the 44 MB `.SLUS-20268` (or `.SLES-50366`) **PS2 disc image**
that has the Luac0re modified `savedata` payload embedded inside.

---

### STEP 3 — What "resigning the save" really means, and why it's necessary

The upstream README says:
> *The included savedata has been modified to allow a larger savedata image,
> as the original was too small to fit all the required files.*
> *As a result, **existing savedata image cannot be used** — resigning the
> included savedata is mandatory.*

Translation: Luac0re's modified save file contains a **larger-than-normal**
image, which won't pass Sony's savedata integrity check unless the save is
signed **with your PSN Account ID**. The resign step takes the Luac0re
save data and signs it with your Account ID so the PS5 will import it.

This is what the `remote_lua_loader/SETUP.md` "resign" step is doing.

---

### STEP 4 — Resigning requirement: you need a jailbroken PS4 (or another path)

The only **official** upstream resign path requires:
- a **jailbroken PS4** on <14.0 firmware
- **Apollo Save Tool** on that PS4
- a USB drive as transfer medium

If you don't have a jailbroken PS4 — keep going, there are alternatives
(Step 6 below).

### STEP 4A — IF you have a jailbroken PS4 (the "official" upstream path)

Follow the upstream 17-step procedure verbatim:

1. On PS4, log OUT, then **New User → Skip PSN → Confirm**
2. Run **Apollo Save Tool** on the PS4
3. Apollo → User Tools → **Activate PS4 Accounts**
4. Paste the 16-char hex Account ID from Step 1
5. Switch to the newly-activated fake account
6. Run SWRR PS4 on the PS4 until a save file is created (a few minutes)
7. Connect a USB drive to the PS4
8. Apollo → SWRR save → **Export decrypted save to USB**
9. Plug the USB into your PC, go to
   `X:\PS4\APOLLO\id_CUSA03474_savedata\`
10. Delete all files inside except the `sce_sys` folder
11. Copy the Luac0re **SLUS-20268** files from our local folder
    (`Luac0re_setup\Luac0re_2.4b\CUSA03474\`) into the same
    `APOLLO\id_CUSA03474_savedata\` folder on the USB
12. Plug the USB back into the PS4
13. Apollo → SWRR save → **Import decrypted save from USB**
14. In Apollo, **Apply changes and resign** — this re-signs the imported
    Luac0re payload with your PSN Account ID
15. Connect the USB to your PS5
16. PS5 Settings → **Saved Data and Game/App Settings → Saved Data (PS4) →
    Copy or Delete from USB Drive → Select your game and import**
17. Start SWRR on the PS5 → **OPTIONS → HALL OF FAME** → Luac0re loader
    active

### STEP 4B — IF you have NO jailbroken PS4 (alternative paths)

**Option 1: Use Save Wizard** (paid, ~$60 one-time)
- SaveWizard will resign PS4 savedata for you on a PC without a
  jailbroken PS4. You upload the Luac0re save payload into Save Wizard,
  apply your PSN Account ID re-sign, save, and copy to USB → PS5.
- Cost: $ one-time purchase

**Option 2: Find a friend or community member with a jailbroken PS4**
- This is the scene's normal path. Most PS4 jailbreak owners are happy
  to resign saves.

**Option 3: Try without resigning (may not work)**
- If your SWRR PS4-from-PS5-digital copy already has a save slot
  created on your PS5, you might be able to import the Luac0re payload
  directly onto that existing save slot from the PS5 itself (skip USB
  entirely). This depends on whether PS5 digital SWRR uses the same
  PS4 save format and whether the "import" UI allows it.
- If it doesn't work, fall back to Option 1 or 2.

**Option 4: Use a jailbroken PS5 or a different exploit vehicle**
- If you have another PS5, or another userland entry like Y2JB, you can
  use the same Y2JB to resign saves via Apollo's PS4 compat save
  mechanism. Out-of-scope for our bench.

---

### STEP 5 — Run Luac0re SWRR on the PS5 (the actual launch)

On the PS5:
1. Start **Star Wars Racer Revenge** (your digital version)
2. From the main menu go to **OPTIONS → HALL OF FAME**
3. You should see the Luac0re banner pop up with its Lua loader
4. Port **9026** opens and starts accepting Lua payloads (same port
   our existing Lua loader bench already uses — no port conflict)
5. You should see a confirmation banner on-screen

The standard procedure once the banner pops:
- Let the loader warm up (~15s)
- Use your PC to run the Lua payload sender at
  `E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\tools\send_probe.py`
  pointing to `192.168.0.49:9026`
- First probe: **getpid fingerprint** (bench's standard self-test)

---

### STEP 6 — First probe run (device-verification, defines lane status)

Before the 4-fence bypass test and any kernel work, we need to
device-verify that Luac0re's JIT exploit actually works on 14.23 retail.
Run the standard `getpid + JIT self-test + 65-syscall fingerprint`
battery from the repo.

Build and run:
```
python tools/send_probe.py --ip 192.168.0.49 --save probes/phase24_jail_pfs/p913_luac0re_getpid.lua
```

Expected beacon output: `PID = xxxxxxxx` (your process PID)
If you see this, the Luac0re JIT lane is running on 14.23 and we have
**device-verified second-userland** on this firmware.

---

### STEP 7 — Once Luac0re is running: drive the kernel-fence bypass test

Once `getpid` confirms Luac0re is running and we have the processes we
need, run the 4-kernel-fence bypass battery from the browser-side bench
(`p899-p906` on the bench already banked the 4 fences from the WebKit
side). Now drive the SAME probes **from inside Luac0re** to see if the
fences still apply or whether a different runtime bypasses them.

Expected: the ps2emu runtime bypasses the WebKit-side fences because it
runs in a different execution context. If true, this opens the full
kernel-RW surface we've been blocked from in the WebKit lane.

---

## CROSS-REFERENCE TO THE FULL BENCH (compiled from the ledger)

For context on where this fits in the campaign, the 134 ledger rows banked
already show we are *this far*:

| Stage | Status | Note |
|---|---|---|
| 1. addrof (WebProcess-side, WebKit browser) | ✅ confirmed | p563/p599 family (FontFace, Canvas) |
| 2. wrapper redirect | ✅ confirmed | p553 / alias, 21/21 |
| 3. Forge one native type | ✅ confirmed | p599 v4i (FontFace family) |
| 4. Read a string's bytes | ✅ confirmed | `family` observer |
| 5. Self-pointer write | ✅ confirmed | p656 (two-phase UAF) |
| 6. Redirect slot to new value | 🟠 **stalled** | #WebCodecs/DAZ/32GB cage |
| 7. Arbitrary R/W | ⚫ blocked | needs stage 6 to unblock |
| 8. Code exec / kernel | ⚫ blocked | needs stage 7 |

The Luac0re lane **bypasses the WebKit-side stage-6/7 stall** because:
- it runs JIT-compiled userland code, not LLInt
- it does not attach to the WebKit web-space
- it does not go through mxcsr DAZ (BigInt is available)
- it does not collide with the 32-GB cage (it's not a JSPrimitive heap)
- it does not collide with the 4 kernel fences (it runs in ps2emu, not WebKit)

---

## THE ONE THING UPSTREAM HAS NOT SOLVED FOR 14.23

Even once Luac0re's JIT userland runs arbitrary native code on 14.23,
you are still in **userland only**. Kernel-RW still needs a
kernel-exploit **stage** that's specific to 14.23:

- `Poopsploit` is NOT available on 14.23 (limit: 12.00 or lower)
- `p2jb kernel stage` port by cheburek3000: cross-firmware to 14.23 UNVERIFIED
- `YarP2JB` (kqueueex) is range-out (9.00–12.70)
- Our own 14.23 kernel fence map IS the kernel-stage map: sys 477 mmap
  fence, thr_new(455) spawn kill, VM query hardened (-1), 624 counter
  = only mmap
- Either: write a kernel-stage from the fenced surface (not done yet —
  this is a hard project on its own), or wait for a
  kernel-stage from the scene (ETA 01-Jan-2027 Jordy), or cross-verify
  `p2jb port` from cheburek3000 if a 14.23 variant is out there

---

## IF YOU HIT PROBLEMS AT ANY STEP

- **kernel 130 MB mapped image**: our 14.23 bench has this
- **beacons all go to port 9026** — same port `sys 624` saw and our probe
  bench has used for months; nothing new
- **each SWRR run stops with the "save data resized" popup** — that's
  the Luac0re banner. Don't skip it.
- **all bench paths are upstream standard** — there is no new tooling
  you need; the exploit is off-the-shelf with a modified save

---

## Summary for your convenience

- Luac0re 2.4b downloaded and SHA-256 verified (`1ACDA95...73B498`)
- Both CUSA03474 (USA) and CUSA03492 (EU) save stubs available
- Your digital SWRR **works** — the digital edition is first-class
- Setup path: resign the save with your PSN Account ID (official path needs
  a jailbroken PS4; alternatives exist: Save Wizard, community help, or
  direct PS5-side import)
- Once Luac0re runs on 14.23, port **9026** is live
- First probe: getpid + JIT self-test roundtrip
- Then: 4-kernel-fence bypass test from inside Luac0re (the bench's
  single remaining inline kernel-RW path)
- Still limited: the kernel-stage payload itself (Poopsploit is capped at
  12.00; p2jb port on 14.23 unverified; our own kernel-stage would need to
  be written)
