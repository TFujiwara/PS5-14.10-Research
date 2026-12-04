-- CRASH_CLASS: MODERATE
-- PROBE p905: READ-only lane on the canonical shape — the last discriminator
-- (if reads also kill, the mmap'd region is entirely untouchable, and the
-- 14.23 kernel startled a pillowy fence. If reads survive, the shape is a
-- W^X-style kernel write-fence reachable via the userland's write path.)
--
-- p899-p904 have banked: mmap ok, write mid-loop/loop-start kills the
-- loader x5 boots in two different shapes/sizes; p902 confirms all syscall
-- lanes stay healthy and 547 says the kernel doesn't RECOGNIZE the mapping.
--
-- This probe MAP'S last and touches with LOAD-side read ONLY. no wd, no wq.
print("=== PROBE p905: READ-ONLY lane on 1199m canonical shape on 14.23 ===")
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

print("[1] mmap 0x800000/prot=3/flags=0x1002 (canonical)")
local sc_mmap = mk(477)
local ctr = sc_mmap(uint64(0), uint64(0x800000), uint64(3),
    uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
local ch, cl = get_hi_lo(ctr)
print("  hi=" .. tostring(ch) .. " lo=" .. tostring(cl))
if ch >= 0xFFFF0000 then print("FATAL"); return end
local ctr_base = cl
print("  ctr_base=" .. ctr_base)
print("  alive: " .. tostring(alive()))

print("[2] ONE READ ONLY at ctr_base (no writes)")
local v1 = rd(ctr_base)
print("  read[0]: " .. tostring(v1))
print("  alive after read 0: " .. tostring(alive()))

print("[3] reads at a few other offsets")
local offs = {0x800, 0x1000, 0x10000, 0x100000, 0x400000}
for _, o in ipairs(offs) do
    local v = rd(ctr_base + o)
    print("  read 0x" .. string.format("%X", o) .. " = " .. tostring(v))
end
print("  alive after all reads: " .. tostring(alive()))

print("[4] sys 547 query on ctr_base (was unprinted in p904 because of [4]'s kill)")
local qbuf = memory.alloc(0x100)
for i = 0, 0xFF, 4 do wd(N(qbuf) + i, 0) end
local ok547, rv547 = pcall(function() return N(mk(547)(uint64(ctr_base), uint64(N(qbuf)))) end)
print("  547 ok=" .. tostring(ok547) .. " rv=" .. tostring(rv547))
print("  alive: " .. tostring(alive()))

print("[5] sys 674 virtual_query_all snapshot (reads VM map via syscall — no mem-lib)")
local q674 = memory.alloc(0x2000)
for i = 0, 0x2000 - 4, 4 do wd(N(q674) + i, 0) end
local ok674, rv674 = pcall(function() return N(mk(674)(uint64(0), uint64(N(q674)), uint64(0x2000), uint64(0), uint64(0), uint64(0))) end)
print("  674 ok=" .. tostring(ok674) .. " rv=" .. tostring(rv674))
print("  alive: " .. tostring(alive()))

print("")
print("canary=" .. tostring(alive()))
print("=== p905 COMPLETE — read-only lane on the canonical mmap ===")
