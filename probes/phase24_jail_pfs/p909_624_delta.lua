-- CRASH_CLASS: LOW
-- PROBE p909: sys 624 VM-map timestamp delta for sys 477 mmap
--
-- prior law (CLAUDE.md): 624 counts VM operations, +5 per mmap, +0 jitter,
-- monotonic (52b, 14.10). If 14.23 preserves the +5-per-mmap delta, then
-- sys 477/12 DID do its VM ops and the visible map is discrete-but-unreadable
-- through 547/674 which are hardened. If delta=0, mmap no longer touches
-- the VM map on 14.23 (container-only mapping), explaining everything from
-- p899 to p908 — the mmap region really is NOT IN 547's VM-map.
--
-- 624 is no-arg self-vs-syscall-lane safe (p902 ran it at 3376 rv)

print("=== PROBE p909: sys 624 pre/post mmap delta ===")
print("")

local function N(v)
    if v == nil then return nil end
    if type(v) == "table" then
        local h, l = v.h, v.l
        if h and h >= 0x80000000 then h = h - 0x100000000 end
        return h * 4294967296 + (l or 0)
    end
    if type(v) == "number" then
        if v >= 0x8000000000000000 then v = v - 0x10000000000000000 end
        return v
    end
    return tonumber(v) or 0
end
local function mk(n)
    local t = {}
    for k, v in pairs(syscall.pipe) do t[k] = v end
    setmetatable(t, getmetatable(syscall.pipe))
    t.syscall_no = n
    return t
end
local function wd(a, v) pcall(function() memory.write_dword(uint64(a), uint64(v)) end) end
local function get_hi_lo(val)
    if type(val) == "table" and val.h then return val.h, val.l end
    return 0, N(val)
end

local stub = syscall.pipe.fn_addr
local pid = N(native.fcall_with_rax(stub, 20))
print("pid=" .. pid)
local function alive() return N(native.fcall_with_rax(stub, 20)) == pid end

local sa = memory.alloc(0x20)
wd(N(sa), 1); wd(N(sa)+8, 0); wd(N(sa)+16, 0)
pcall(function() mk(416)(uint64(11), sa, uint64(0)) end)
pcall(function() mk(416)(uint64(12), sa, uint64(0)) end)

local sc_mmap = mk(477)
local sc_624 = mk(624)

local function read624()
    local ok, v = pcall(function() return N(sc_624(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0))) end)
    return ok and v or nil
end

print("[1] read 624 3x baseline")
local b1 = read624(); local b2 = read624(); local b3 = read624()
print(string.format("  624: %s %s %s", tostring(b1), tostring(b2), tostring(b3)))
print("  alive: " .. tostring(alive()))

print("")
print("[2] mmap fresh 0x1000 (no other op)")
local pb_res = sc_mmap(uint64(0), uint64(0x1000), uint64(3),
    uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
local pbh, pbl = get_hi_lo(pb_res)
print("  hi=" .. tostring(pbh) .. " lo=" .. tostring(pbl) .. " pb=" .. tostring(pbl))
if pbh >= 0xFFFF0000 then print("FATAL"); return end
local a1 = read624(); local a2 = read624(); local a3 = read624()
print(string.format("  624 post-mmap: %s %s %s", tostring(a1), tostring(a2), tostring(a3)))
print("  alive: " .. tostring(alive()))

if b3 and a1 then
    local d = a1 - b3
    print(string.format("  post-mmap 624 delta = %s  (14.10 canonical: +5 per mmap)", tostring(d)))
    if d == 0 then
        print("  DELTA 0 on 14.23: sys 477 mmap does NOT bump the VM map — the fresh region")
        print("  is NOT in sys 624's VM counter, consistent with 547/674 refusing it.")
        print("  sys 477 on 14.23 maps OUTSIDE the VM map entirely (a separate container).")
    elseif d == 5 then
        print("  DELTA +5: canonical mmap vm ops still counted; the region IS in the VM map,")
        print("  but 547/674 have been hardened to the -1 lane")
    else
        print("  DELTA = " .. tostring(d) .. " (non-canonical value: the mmap path's vm-op cost changed)")
    end
end

print("")
print("[3] second mmap for a repeat baseline (different 477 result)")
local pb_res2 = sc_mmap(uint64(0), uint64(0x1000), uint64(3),
    uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
local pbh2, pbl2 = get_hi_lo(pb_res2)
print("  second mmap hi=" .. tostring(pbh2) .. " lo=" .. tostring(pbl2))
if pbh2 < 0xFFFF0000 then
    local c1 = read624(); local c2 = read624()
    print(string.format("  624 post-2nd-mmap: %s %s", tostring(c1), tostring(c2)))
    if a3 and c1 then
        print(string.format("  2nd-mmap delta = %s", tostring(c1 - a3)))
    end
end
print("  alive: " .. tostring(alive()))

print("")
print("canary=" .. tostring(alive()))
print("=== p909 COMPLETE — 624 delta for 477 mmap on 14.23 ===")
