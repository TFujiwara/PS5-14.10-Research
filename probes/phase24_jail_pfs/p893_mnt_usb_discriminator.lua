-- CRASH_CLASS: LOW
-- PROBE p893: Theory N sliver — /mnt visibility WITH a USB volume mounted
--
-- prior art: 290a (fs roots WITHOUT usb mounted: /mnt=-1, /mnt/usb0=-1 —
--   inconclusive between "sandbox denies" and "nothing mounted"),
--   392f (stat battery: /mnt never in list), 91a (sys 630 mount enum
--   credential-gated), docs/UNTESTED_THEORIES.md Theory N (eljcn
--   pfsmnt confused-deputy, "one sliver unbanked").
--
-- Context: the loader runs post-game-launch (jail intact). A USB volume
-- mounted by the system at /mnt/usb0 is a SYSTEM-side mount; if its
-- path is openable from our jail, the kernel performs its own PFS/FAT
-- handling for us — a deputy by definition. 290a could not discriminate
-- because no volume was mounted. This run discriminates: operator has
-- inserted a USB drive (FAT32/exFAT) BEFORE sending this probe.
--
-- Steps:
--   stat(188) on /mnt and /mnt/usb0         — visibility of the mount tree
--   open(5)  on /mnt, /mnt/usb0             — read-only fd
--   getdirentries(272) on any fd that opens — member listing
--   stat on a filename inside the volume    — depth 2 reach
--   sys 674 region scan for mount-path strings — cross-check
--
-- Expected per sandbox design: -1 everywhere. If anything opens: the
-- theory opens; foreign-title mount paths become next.

print("=== PROBE p893: /mnt with-USB discriminator ===")
print("")

local function to_num(v)
    if type(v) == "table" and v.tonumber then return v:tonumber() end
    return tonumber(v) or 0
end
local function make_syscall(num)
    local t = {}
    for k, v in pairs(syscall.pipe) do t[k] = v end
    t.syscall_no = num
    setmetatable(t, getmetatable(syscall.pipe))
    return t
end
local function h64(v) if type(v) == "table" then return v.h or 0 else return 0 end end
local function l64(v) if type(v) == "table" then return v.l or 0 else return to_num(v) end end

local sc_stat  = make_syscall(188)
local sc_open  = make_syscall(5)
local sc_close = make_syscall(6)
local sc_getd  = make_syscall(272)
local sc_674   = make_syscall(674)   -- VM map enum (region names cross-check)

local function sname(s)
    local buf = memory.alloc(#s + 1)
    for i = 1, #s do memory.write_byte(buf + i - 1, string.byte(s, i)) end
    memory.write_byte(buf + #s, 0)
    return buf
end

local function p_stat(path)
    local sb = memory.alloc(256)
    local rv = sc_stat(uint64(0), sname(path), uint64(sb), uint64(0), uint64(0), uint64(0))
    return tostring(rv)
end

local function p_open(path)
    local rv = sc_open(uint64(0), sname(path), uint64(0), uint64(0), uint64(0), uint64(0))
    return to_num(rv)
end

local function p_dirent(fd)
    local buf = memory.alloc(4096)
    local nread = memory.alloc(8)
    memory.write_qword(nread, 0)
    -- candidate base 272 with (fd, buf, bufsize, cookie(nread))
    local rv = sc_getd(uint64(0), uint64(fd), uint64(buf), uint64(4096), uint64(nread), uint64(0))
    local n = to_num(memory.read_qword(nread))
    return tostring(rv), tonumber(n or 0)
end

print("[p893] control: stat / works?")
print("  stat /        -> " .. p_stat("/"))
print("  stat /app0    -> " .. p_stat("/app0"))
print("")
print("[p893] Theory N discriminators (USB is expected MOUNTED this run):")
print("  stat /mnt         -> " .. p_stat("/mnt"))
print("  stat /mnt/usb0    -> " .. p_stat("/mnt/usb0"))
print("  stat /mnt/usb0/.  -> " .. p_stat("/mnt/usb0/."))
print("")
print("[p893] open + readdir:")
for _, p in ipairs({"/mnt", "/mnt/usb0"}) do
    local fd = p_open(p)
    print("  open " .. p .. " -> fd=" .. tostring(fd))
    if fd and fd > 0 then
        local rv, n = p_dirent(fd)
        print("    getdirentries(272) -> rv=" .. tostring(rv) .. " nread=" .. tostring(n))
        sc_close(uint64(0), uint64(fd), uint64(0), uint64(0), uint64(0), uint64(0))
    end
end
print("")
print("[p893] depth-2 reach (a named file if the listing gave us one):")
for _, p in ipairs({"/mnt/usb0/PS5", "/mnt/usb0/media", "/mnt/usb0/p893.txt"}) do
    print("  stat " .. p .. " -> " .. p_stat(p))
end
print("")
print("[p893] sys 674 mount-path cross-check (region names):")
local outbuf = memory.alloc(0x4000)
local ok674 = pcall(function()
    local rv = sc_674(uint64(0), uint64(outbuf), uint64(0x4000), uint64(0), uint64(0), uint64(0))
    print("  674 rv=" .. tostring(rv))
end)
if not ok674 then print("  674 pcall failed (safe skip)") end
print("")
print("=== p893 COMPLETE ===")
