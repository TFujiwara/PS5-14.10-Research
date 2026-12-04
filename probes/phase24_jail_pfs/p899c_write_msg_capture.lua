-- CRASH_CLASS: LOW
-- PROBE p899c: write-path exception capture on 14.23 (p899b refinement)
--
-- prior art:
--   p899:  shape survives sigaction + shared-alloc but dies in the
--          probe_block zero loop (2048 wq without pcall
--   p899b: each write pcall'd — loader died in the FIRST 10-write round
--          before the first checkpoint; the exception was swallowed
--
-- THIS run: 10 SEPARATE small writes with the exception message captured
-- VERBATIM from Lua: `pcall(...)` returns (false, errmsg) — print errmsg.
-- Then pause with a print; the loader's overall survival after 10 writes
-- bisects the kill-window precisely. Everything else is the p899 shape.

print("=== PROBE p899c: write-path exception capture ===")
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

-- sigaction 11/12 SIG_IGN
local sa = memory.alloc(0x20)
wd(N(sa), 1); wd(N(sa)+8, 0); wd(N(sa)+16, 0)
pcall(function() mk(416)(uint64(11), sa, uint64(0)) end)
pcall(function() mk(416)(uint64(12), sa, uint64(0)) end)

-- FRESH mmap each connection, single-shot — no loops with pcall
print("[1] mmap 0x4000 MAP_SHARED prot=3 (fresh)")
local sc_mmap = mk(477)
local pb_res = sc_mmap(uint64(0), uint64(0x4000), uint64(3),
    uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
local pbh, pbl = get_hi_lo(pb_res)
print("  hi=" .. tostring(pbh) .. " lo=" .. tostring(pbl))
if pbh >= 0xFFFF0000 then print("FATAL mmap"); return end
local pb = pbl
print("  pb=" .. tostring(pb))
print("  alive post-mmap: " .. tostring(alive()))

-- 10 writes, each pcall'd, with err.message printed VERBATIM
print("[2] 10 targeted writes, each pcall'd; errmsg verbatim")
for i = 0, 9 do
    local va = pb + i * 8
    local ok, err = pcall(function()
        memory.write_qword(uint64(va), uint64(0x5A5A0000 + i))
    end)
    if ok then
        print(string.format("  write[%2d] @0x%08X: OK", i, va))
    else
        local msg = tostring(err)
        if #msg > 200 then msg = msg:sub(1, 200) end
        print(string.format("  write[%2d] @0x%08X: %s", i, va, msg))
    end
    -- heartbeat alive check per write
    if not alive() then
        print(string.format("      (loader died at write idx=%d)", i))
        print("=== DEAD ===")
        return
    end
end

-- 3 checkpoint reads to cross-check loader still alive
print("[3] checkpoint reads after the 10 writes")
for i = 0, 2 do
    local v = rd(pb + i * 8)
    print(string.format("  read[%d] @0x%08X: %s", i, pb + i*8, tostring(v)))
end
print("  alive after reads: " .. tostring(alive()))

-- Test the write path with a DIFFERENT backing (non-MAP_SHARED): anonymous
print("[4] Anonymous mmap-then-write x3 (control lane, same prot/size)")
local anon_res = sc_mmap(uint64(0), uint64(0x1000), uint64(3),
    uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
local anh, anl = get_hi_lo(anon_res)
print("  anon hi=" .. tostring(anh) .. " lo=" .. tostring(anl))
if anh < 0xFFFF0000 then
    for i = 0, 2 do
        local va = anl + i * 8
        local ok, err = pcall(function()
            memory.write_qword(uint64(va), uint64(0xAABBCCDD + i))
        end)
        if ok then print(string.format("  anon write[%d] @0x%08X: OK", i, va))
        else print(string.format("  anon write[%d] @0x%08X: %s", i, va, tostring(err))) end
    end
end
print("  alive: " .. tostring(alive()))

-- Third lane: MAKE SURE the initial mmap RES data itself is the 1199m shape —
-- if this write path works clean here, the p899 kill was about a LOLSED state
-- not the write lane, and p899b's instant death was something else
print("")
print("[5] mmap reuse check: write the SAME probe_block address again x3")
for i = 0, 2 do
    local va = pb + i * 8
    local ok, err = pcall(function()
        memory.write_qword(uint64(va), uint64(0xC0FFEE + i))
    end)
    if ok then print(string.format("  rewrite[%d] @0x%08X: OK", i, va))
    else print(string.format("  rewrite[%d] @0x%08X: %s", i, va, tostring(err))) end
end

print("")
print("canary=" .. tostring(alive()))
print("=== p899c COMPLETE ===")
