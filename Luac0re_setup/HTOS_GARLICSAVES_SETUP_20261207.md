# HTOS / garlicsaves setup — resigning SWRR Luac0re save WITHOUT a jailbroken PS4
## Date 2026-12-07 · Audience: operator holding SWRR digital on PS5 14.23
## Previous blocker: no jailbroken PS4 for Apollo resigning
## Previous attempt: PS5 update-blocked the USB save copy flow (PUP pending)
## Update-blocker: RESOLVED (3-layer defense, see Luac0re_setup/UPDATE_BLOCK_LAYERS_20261207.md)

══════════════════════════════════════════════════════════════════════

## WHAT HTOS IS

"HTOS" (short for *Homebrew Console Save Handler*) is the community
save-resign infrastructure that replaced Gezine's earlier
garlic-savemgr, Discord-bot resign, and heavy NiceGUI desktops.

It exposes a web UI on `garlicsaves.com` that lets a **user without a
jailbroken PS4**:

1. register an account at `/register` (free, instant)
2. create a **profile** on the dashboard containing their actual
   PSN Account ID (16-char hex, from Settings → Account Info)
3. upload encrypted PS4 save files (pairs: `savename` + `savename.bin`)
   using the normal PS5 "USB export" format
4. use the **Resign** operation to re-sign the save with the profile's
   PSN Account ID
5. optionally use the **Luac0re** tab: **Quick-resign for Star Wars:
   Racer Revenge exploit saves (US/EU)** — a one-click upload-slot where
   you upload the Luac0re-SWRR payload file and the site returns a
   properly-signed PS4 save pair ready to re-import into the PS5
6. download the result, plug the USB back into the PS5, and import the
   resigned save

No official jailbroken PS4 is needed for the **resign** lane — the site
runs the resigning on the edge via workers (`garlic-worker` C agents
running on volunteer PS4s). The last count the bench observed was
**55 workers / 980,443 jobs processed**.

## WHY THE HTOS RESIGN LANE DOESN'T WORK EVERY TIME

From the bench and the scene forums:
- `garlicsaves.com` occasionally has **no workers online** (see the
  "site is having problems and there is no workers online" note from
  the video tutorial of 2026-03-14). Retry after some minutes or
  hours.
- The **Luac0re quick-resign tab** might be temporarily busy if several
  users are posting at the same time. Be patient; the job runner has an
  SSE log stream so you can see progress live.
- **File format check**: the site expects the pair **`savename` +
  `savename.bin`**. The Luac0re 2.4b save folder has the format
  `SLUS-20268` (44 MB binary image) and `SLUS-20268.bin` (96 B disc
  stub) — those are NOT the same as a "PS4 savedata pair". The
  quick-resign tab is special-cased for the SWRR/Luac0re payload.
  If the tab is missing, upload the two files as a manual "Resign"
  operation on the Comms tab, naming them the way the site expects.
- The operator must have enough space on the PS5's USB drive for the
  full 44 MB + 96 B pair, plus ~50 MB of head-room for the resign
  pipeline.

## STEP-BY-STEP (for the operator doing this for the first time)

### Step 1: Create a garlicsaves.com account
- Go to `https://garlicsaves.com/register`
- Enter username, email, password (free, no charge)
- Click Sign In

### Step 2: Create a profile with your PSN Account ID (16-char hex)
- Dashboard → Profiles → Add Profile
- Name: e.g. `mainSWRR14_23`
- PSN Account ID (hex): paste the 16-char hex from
  Settings → Users and Accounts → Account → **Account Information**
- Click **Add Profile**

### Step 3: Fetch the Luac0re save files (already prepared locally)
- Dir: `E:\Proyectos\WIP\PS5-1410\PS5-14.10-Research\Luac0re_setup\Luac0re_2.4b\CUSA03474\`
  - `SLUS-20268` (44,302,336 B) — this is the SWRR PS2 disc image
    containing the Luac0re JIT shellcode + savedata, USA edition
  - `SLUS-20268.bin` (96 B) — the optional ISO stub (not for upload),
    ignore for digital SWRR
- Copy the two files to a USB drive in FAT32 / exFAT for the next step.
  The file name expected at Step 5 upload is "SLUS-20268" / "SLUS-20268.bin".

### Step 4: Quick-resign via HTOS's Luac0re tab
- `garlicsaves.com` → **Luac0re** tab in the navbar
- Choose the USA edition (or EU if you're in Europe)
- Upload `SLUS-20268` and `SLUS-20268.bin` as a pair
- Pick your `mainSWRR14_23` profile
- Click **Resign**
- Monitor the SSE log stream
- Once done, the response is a single downloadable ZIP
  (`savename` + `savename.bin` pair) that is a **properly-signed PS4
  savedata ready for the PS5 to import directly**

### Step 5: Import the result back into the PS5
- Unzip the downloaded response
- Copy the `savename` + `savename.bin` pair to a USB drive,
  formatted FAT32 or exFAT
- Insert USB into PS5
- Go to Settings → **Saved Data and Game/App Settings** →
  **Saved Data (PS4)** →
  **Copy or Delete from USB Drive → Select SWRR → Copy**
- The console may or may not throw an update warning — with our
  3-layer DNS block from `UPDATE_BLOCK_LAYERS_20261207.md` this should
  pass automatically.
- After the copy is done, quit Settings.

### Step 6: Boot Star Wars Racer Revenge → OPTIONS → HALL OF FAME

- Loader banner with "Mounting save data for Lua transition USA version
  detected. Initializing JIT exploit."
- port **9026** opens (our bench Lua loader port)
- push `p913_luac0re_getpid.lua` from the bench script
- Landed → kernel-fence test probes inside the ps2emu lane

---

## PROS AND CONS

| Aspect | HTOS / garlicsaves path | Jailed PS4 Apollo path |
|---|---|---|
| Cost | free | free |
| Setup time | < 10 min | 30 min + need a JB PS4 |
| Internet | **yes — needs to be active** | no |
| Hardware | none, just PC + browser | jailbroken PS4 |
| Stability | some "site is down / no workers" windows | robust |
| Luac0re-quick-resign | yes (tab + workflow) | yes, by following the `remote_lua_loader/SETUP.md` Apollo path |
| Region handling | US / EU / both | US / EU / both |

## CAVEATS

- garlicsaves.com is host-dependent and doesn't run 24/7 with uptime
  guarantees. If it is offline at a particular moment, retry after a few
  minutes; the site usually comes back within an hour.
- One successful run per WebProcess (we already know this from the
  `p563-p599` FontFace bench law). Each Luac0re JIT pulse needs a
  fresh save.
- The bench has been **estimating** garlic's reliability from the
  community video; we don't hold a garlicsaves.com account on our
  side. Success is not guaranteed on the first attempt; retry as
  needed.

## ALTERNATIVE HTOS-SIBLINGS

- `earthonion/HTOS-web` (this one's upstream repo)
- `earthonion/garlic-savemgr` (X-companion to HTOS)
- `earthonion/GarlicTransfer` (PS4/PS5 savedata transfer, useful if you
  already have a JB PS4 around)

## CREDITS AND DISCORD LINK (from the scene)

- HTOS / garlicsaves / garlic-worker — developed by `earthonion`
- Discord: `https://discord.gg/WAjsqN5FUb`
- Ko-fi: `https://ko-fi.com/earthonion`
- PGP: `25F9 762D 2597 2627 15B9 9200 71AE 4A88 D93C C98A` (verify on
  `garlicsaves.com/.well-known/pgp.asc`)

══════════════════════════════════════════════════════════════════════

# ONE-LINER SUMMARY

Get a free account at garlicsaves.com, paste your 16-char PSN Account
ID, upload the `SLUS-20268` + `SLUS-20268.bin` pair from
Luac0re_setup\. The web UI has a dedicated "Luac0re" tab that does
quick-resign for the Star Wars Racer Revenge exploit saves directly
(no jailbroken PS4 needed) — one click and you download the properly
signed PS4 savedata, then import to the PS5 via Settings, no other
steps needed.
