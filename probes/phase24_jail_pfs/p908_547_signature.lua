-- CRASH_CLASS: LOW
-- PROBE p908: sys 547 — the 123a canonical (14.10 bench) invocation shape
--
-- 123a (14.10, 2026-10-21) used 547 with (region_addr, out_buf) and it
-- WORKED — ret=0 with a full 0x18 record (start/end/prot/flags).
-- p902 on 14.23 called 547(pb, buf) and got -1. p907 used 547(module-or-alloc)
-- and hung.
--
-- 123a's shape: 547(addr=REGION_BASE, out=buf) with BOTH args in that order
-- — and the 13.60 audit's HUNT_MATRIX row for 547 says narg=2, handler
-- 0xffffffff80ce2020 (sys_query_memory_protection), "fixed 0x18, fully init".
--
-- 1199-p907 shapes: 547(pb, buf) → -1. Two possibilities:
--   A) 547 has become addr-first, then returned 0 once p902+ used the region
--      coverage and refuted the 0x2 SECOND-arg form — unlikely as shape is same
--   B) 547's new semantics on 14.23 is a different record; the -1 came from a
--      region-lookup MIS (sys 674's map on the fresh mmap is different)
--
-- This probe re-uses 123a's exact 0x18 record-layout expectation, with fresh
-- and known regions, to map the sys-547 signature 14.23-vs-14.10 in one run.
-- p907's module-base-547-hang means we only 547 shapes where p902 verified
-- alive; the fresh-mmap region is the family that DID resolve (-1) so that
-- is the safe lane for 547 on 14.23.

print("=== PROBE p908: sys 547 signature map (14.23) ===")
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
local sc_547 = mk(547)
local sc_674 = mk(674)

-- ONE fresh mmap (banked from p906, safe shape)
print("[1] mmap 0x1000/prot=3/flags=0x1002")
local pb_res = sc_mmap(uint64(0), uint64(0x1000), uint64(3),
    uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
local pbh, pbl = get_hi_lo(pb_res)
print("  hi=" .. tostring(pbh) .. " lo=" .. tostring(pbl) .. " pb=" .. tostring(pbl))
if pbh >= 0xFFFF0000 then print("FATAL"); return end
local pb = pbl
print("  alive: " .. tostring(alive()))

print("[2] sys 547 signature test on pb: 3 shapes")
local qbuf = memory.alloc(0x200)
for i = 0, 0x200 - 4, 4 do wd(N(qbuf) + i, 0) end

-- shape A: (addr, out) — the 123a canonical
local rA = nil
local okA = pcall(function() rA = N(sc_547(uint64(pb), uint64(N(qbuf)))) end)
print(string.format("  shapeA 547(pb, out): ok=%s rv=%s", tostring(okA), tostring(rA)))
print("  alive: " .. tostring(alive()))

-- shape B: (out, cmd) — the 54i alternate
local rB = nil
local okB = pcall(function() rB = N(sc_547(uint64(N(qbuf)), uint64(0))) end)
print(string.format("  shapeB 547(out, 0): ok=%s rv=%s", tostring(okB), tostring(rB)))
print("  alive: " .. tostring(alive()))

-- shape C: (addr, out, size=0x18)
local rC = nil
local okC = pcall(function() rC = N(sc_547(uint64(pb), uint64(N(qbuf)), uint64(0x18), uint64(0), uint64(0), uint64(0))) end)
print(string.format("  shapeC 547(pb, out, 0x18): ok=%s rv=%s", tostring(okC), tostring(rC)))
print("  alive: " .. tostring(alive()))

-- out record dump for ANY shape that returned >= 0 (a "recognized" probe)
if (rA and rA >= 0) or (rB and rB >= 0) or (rC and rC >= 0) then
    print("  some shape succeeded - dump its out record")
    for i = 0, 0x18 - 8, 8 do
        local v = nil
        pcall(function()
            local ok, val = pcall(function() return memory.read_qword(uint64(N(qbuf) + i)) end)
            if ok then v = val end
        end)
        local hv, lv = get_hi_lo(v or 0)
        print(string.format("    out+%02X = 0x%016X", i, (hv or 0) * 4294967296 + (lv or 0)))
    end
end

print("[3] 674 virtual_query_all on the fresh region (was healthy at p902)")
local q674 = memory.alloc(0x2000)
for i = 0, 0x2000 - 4, 4 do wd(N(q674) + i, 0) end
local ok674, rv674 = pcall(function() return N(sc_674(uint64(pb), uint64(N(q674)), uint64(0x2000), uint64(0), uint64(0), uint64(0))) end)
print("  674 ok=" .. tostring(ok674) .. " rv=" .. tostring(rv674))
print("  alive: " .. tostring(alive()))

print("")
print("canary=" .. tostring(alive()))
print("=== p908 COMPLETE — sys 547 signature on 14.23 (123a shape) ===")
