-- CRASH_CLASS: LOW
-- PROBE p911: mmap shape + access in ONE clean shape (the last contcheck)
--
-- When p911 runs, the loader is at a fresh boot (pid will increase). The
-- module-base lane on a clean boot was p899-fine-correct (surviving), and
-- p910's IDLE_TIMEOUT might have been from a stale connection. Try the full
-- battery with a fresh boot and NO memory library access to pb at ANY point:
--
-- lane1: sys 477 mmap (any shape) once
-- lane2: immediately sys 624 (delta expected +5)
-- lane3: immediately sys 674 (should be -1 on 14.23)
-- lane4: then IMMEDIATELY read module base via memory-library (the p898 lane)
-- lane5: then sys 624 once again
-- lane6: attempt the fresh pb read ONCE with a single call into mem-lib
--  (the last-ditch pb touch with SAFE set-side pcall)
--
-- The probe BEGINS with sigaction 11/12 SIG_IGN, every section pcall'd,
-- and every (alive) check that from the syscall lane works CLEAN on 14.23.

print("=== PROBE p911: unified mmap-battery on 14.23 ===")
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
local function rd(a)
    local ok, v = pcall(function() return memory.read_dword(uint64(a)) end)
    if ok then return N(v) end return nil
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
local sc_674 = mk(674)

-- [0] eboot/mem baseline (this worked in p898 on the live loader)
local ib = memory.alloc(0x200)
wd(N(ib), 0x160)
pcall(function() mk(593)(uint64(0), ib) end)
local elo = rd(N(ib) + 0x108) or 0
local ehi = rd(N(ib) + 0x10C) or 0
if elo < 0 then elo = elo + 0x100000000 end
if ehi < 0 then ehi = ehi + 0x100000000 end
local eb_v32 = ((ehi or 0) * 4294967296 + (elo or 0))
print("module base: 0x" .. string.format("%08X%08X", ehi, elo))
local t0 = rd(eb_v32)
print("  module base word0 = " .. tostring(t0))
print("  alive: " .. tostring(alive()))

-- [1] pre-mmap 624
local b624a = N(sc_624(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0))) or 0
print("  [1] 624 pre-mmap = " .. tostring(b624a))

-- [2] mmap fresh region
local pb_res = sc_mmap(uint64(0), uint64(0x1000), uint64(3),
    uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
local pbh, pbl = get_hi_lo(pb_res)
print("  [2] mmap hi=" .. tostring(pbh) .. " lo=" .. tostring(pbl))
if pbh >= 0xFFFF0000 then print("FATAL"); return end
local pb = pbl
local b624b = N(sc_624(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0))) or 0
print("  [3] 624 post-mmap = " .. tostring(b624b) .. " delta=" .. tostring(b624b - b624a))
print("  alive: " .. tostring(alive()))

-- [4] sys 674 -1 expectations
local ok674, rv674 = pcall(function() return N(sc_674(uint64(pb), uint64(N(eb)), uint64(0x2000), uint64(0), uint64(0), uint64(0))) end)
print("  [4] 674 ok=" .. tostring(ok674) .. " rv=" .. tostring(rv674))
print("  alive: " .. tostring(alive()))

-- [5] module base memory library access (post-mmap)
local t1 = rd(eb_v32)
print("  [5] module base word0 after mmap = " .. tostring(t1) .. " (expect same as pre=" .. tostring(t0) .. ")")
print("  alive: " .. tostring(alive()))

-- [6] THE kill test: 1 read from pb through mem-lib (which the p899 x8 boots say kills)
local v = nil
local ok6 = pcall(function() v = rd(pb) end)
print("  [6] pb[0] read via mem-lib: ok=" .. tostring(ok6) .. " v=" .. tostring(v))
print("  alive: " .. tostring(alive()))

print("")
print("canary=" .. tostring(alive()))
print("=== p911 COMPLETE — unified battery on 14.23 ===")
