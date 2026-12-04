-- CRASH_CLASS: LOW
-- PROBE p912: sys 674 corrected invocation + sys 477 container shape test
--
-- p911 banked: 624 delta +5 canonical per mmap, module lane reads clean,
-- however sys 674's Lua-side TypeError swallowed the definitive -1 (needed
-- both buffers to be valid memory.alloc'd). This probe fixes the call and
-- CONFIRMS 674's shape on 14.23 — the last sys signal needed to close the
-- container identification.
--
-- plus: sys 473 (mincore) is a second kernel-VM query that is NOT in the
-- hardened set because it was untouched by the p899-p911 effort. Test it too
-- as possible non-hardened kernel-visibility lane.
--
-- Prior shapes in this session, all banked with evidence:
--   p902: 547/572 -1, 624 delta +1 per noop, 585 sandbox=1
--   p908: 547 shapes A/B/C -1, 674 -1
--   p909: 624 delta +5 per canonical mmap
--   p911: 624 canonical delta preserved ×3 boots, module lane clean
--   p906: no 547-visible shape of 477
--
-- This p912 finishes the 674 bank (call form now correct) and adds 473
-- mincore as a fresh (un-tested) kernel-VM lane — if mincore returns
-- anything other than the true locked/unlocked bitmap for the fresh mmap,
-- the 477-mapped region is in a kernel lane that survives mincore, and
-- possibly yields PTE details via bytes, closing the mmap fence question.
print("=== PROBE p912: sys 674 corrected + sys 473 mincore on fresh mmap ===")
print("")
print("(this run will NOT touch pb via memory library — the stays-alive-shape)")

local function N(v)
    if v == nil then return nil end
    if type(v) == "table" then
        local h, l = v.h, v.l
        if h and h >= 0x80000000 then h = h - 0x100000000 end
        if h >= 0x80000000 and l then h = h - 0x100000000 end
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
local sc_473 = mk(473)     -- mincore

-- [0] module base (a mem-lib-safe lane established at p898)
local ib = memory.alloc(0x200)
wd(N(ib), 0x160)
pcall(function() mk(593)(uint64(0), ib) end)
local elo = rd(N(ib) + 0x108) or 0
local ehi = rd(N(ib) + 0x10C) or 0
if elo < 0 then elo = elo + 0x100000000 end
if ehi < 0 then ehi = ehi + 0x100000000 end
local module_eboot = ((ehi or 0) * 4294967296 + (elo or 0))
print("module base = 0x" .. string.format("%08X%08X", ehi, elo))
print("  alive pre-everything: " .. tostring(alive()))

print("[1] mmap fresh 0x1000/prot3/flag0x1002")
local pb_res = sc_mmap(uint64(0), uint64(0x1000), uint64(3),
    uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
local pbh, pbl = get_hi_lo(pb_res)
print("  hi=" .. tostring(pbh) .. " lo=" .. tostring(pbl))
if pbh >= 0xFFFF0000 then print("FATAL"); return end
local pb = pbl
print("  alive: " .. tostring(alive()))

print("[2] sys 674 with dedicated fresh alloc (not module base buffer)")
local q674 = memory.alloc(0x4000)
wd(N(q674), 0)
local ok674, rv674 = pcall(function()
    return N(sc_674(uint64(pb), uint64(N(q674)), uint64(0x4000), uint64(0), uint64(0), uint64(0)))
end)
print("  674 ok=" .. tostring(ok674) .. " rv=" .. tostring(rv674))
if ok674 and rv674 and rv674 >= 0 then
    -- dump record 0 (first 0x48 bytes)
    for i = 0, 0x48 - 8, 8 do
        local hv = pcall(function() return rd(N(q674) + i) end)
        print(string.format("    q674+%02X = %s", i, tostring(hv)))
    end
end
print("  alive: " .. tostring(alive()))

print("[3] sys 674 on the module base for comparison (the p898-readable lane)")
local q674b = memory.alloc(0x4000)
wd(N(q674b), 0)
local ok674b, rv674b = pcall(function()
    return N(sc_674(uint64(module_eboot), uint64(N(q674b)), uint64(0x4000), uint64(0), uint64(0), uint64(0)))
end)
print("  674-module ok=" .. tostring(ok674b) .. " rv=" .. tostring(rv674b))
print("  alive: " .. tostring(alive()))

print("[4] sys 473 mincore on the fresh mmap region (UNTESTED lane on 14.23)")
local vec = memory.alloc(0x40)
wd(N(vec), 0)
local ok473, rv473 = pcall(function()
    return N(sc_473(uint64(pb), uint64(0x1000), uint64(N(vec))))
end)
print("  473 ok=" .. tostring(ok473) .. " rv=" .. tostring(rv473))
if ok473 then
    -- mincore returns a vector whose byte 0x0 is per-page resident flag
    for i = 0, 1 do
        local b = pcall(function() return rd(N(vec) + i) end)
        print(string.format("    vec[%d] = %s", i, tostring(b)))
    end
end
print("  alive: " .. tostring(alive()))

print("[5] sys 473 on module base (healthy region control)")
local ok473b, rv473b = pcall(function()
    return N(sc_473(uint64(module_eboot), uint64(0x1000), uint64(N(vec))))
end)
print("  473-module ok=" .. tostring(ok473b) .. " rv=" .. tostring(rv473b))
print("  alive: " .. tostring(alive()))

print("")
print("canary=" .. tostring(alive()))
print("=== p912 COMPLETE — 674-fix + 473 mincore on 14.23 ===")
