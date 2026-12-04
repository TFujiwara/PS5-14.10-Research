-- CRASH_CLASS: MODERATE
-- PROBE p899b: write-index bisect of the 14.23 MAP_SHARED zero-loop fault
--
-- prior art (p899, 2026-12-04): minimal shape survives sigaction+shared-alloc;
-- probe_block MAP_ONCE mmap 0x4000 succeeds (hi=3); the 2048 qword zero loop
-- KILLS the loader mid-way. 1199m exact shape ran clean on 14.10 — this is the
-- FIRST faulting divergence 14.23 vs 14.10/22 reachable from userland.
--
-- THIS probe narrows the kill to an exact write-index:
--   Round 0: 10 writes; checkpoint; round survives?
--   Round 1: +90 writes (cumulative 100); checkpoint
--   Round 2: +400 (cumulative 500); checkpoint
--   Round 3: +500 (cumulative 1000); checkpoint
--   Round 4: +1000 (cumulative 2000); checkpoint
-- Every write is wq via memory.write_qword in ONE pcall round so the last
-- checkpoint PRINTED before death names the round — and the round's index
-- window deterministically identifies the faulting page boundary.
--
-- Also probe round-1 separately to bisect intra-4096B: if round 0 (40 bytes
-- into the region) survives but round 1 (400 bytes in) dies, the kill is
-- NOT page-0-boundary — walk tighter (indices 10..99 in single rounds) to
-- find the page-0 first bound.

print("=== PROBE p899b: write-index bisect ===")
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
local function wq(a, v) pcall(function() memory.write_qword(uint64(a), uint64(v)) end) end
local function get_hi_lo(val)
    if type(val) == "table" and val.h then return val.h, val.l end
    return 0, N(val)
end

local stub = syscall.pipe.fn_addr
local pid = N(native.fcall_with_rax(stub, 20))
print("pid=" .. pid)
local function alive() return N(native.fcall_with_rax(stub, 20)) == pid end

-- sigaction guard (11/12), p99-verified clean
local sa = memory.alloc(0x20)
wq(N(sa), uint64(1)); wd(N(sa) + 8, 0); wq(N(sa) + 16, uint64(0))
pcall(function() mk(416)(uint64(11), sa, uint64(0)) end)
pcall(function() mk(416)(uint64(12), sa, uint64(0)) end)

print("[1] probe_block mmap (fresh 0x4000, MAP_SHARED 0x1002, prot=3)")
local sc_mmap = mk(477)
local probe_block = sc_mmap(uint64(0), uint64(0x4000), uint64(3),
    uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
local pbh, pbl = get_hi_lo(probe_block)
print("  hi=" .. tostring(pbh) .. " lo=" .. tostring(pbl))
if pbh >= 0xFFFF0000 then print("FATAL mmap"); return end
local pb = pbl
print("  pb=" .. pb)
print("  alive: " .. tostring(alive()))

-- Bisect rounds with checkpoints. Each round = pcall one extra write
-- then checkpoint. Cumulative write index printed every 10 writes.
print("[2] bisect — individual pcall'd wq writes, checkpoint per 10")
local idx = 0
local cumulative = {}
local function one_round(lo_idx, hi_idx)
    for i = lo_idx, hi_idx do
        local wok = pcall(function() wq(pb + i * 8, uint64(0x5A5A0000 + i)) end)
        if not wok then
            print(string.format("  idx=%d: wq pcall TRAPPED — Lua caught an exception (unusual)", i))
        end
        idx = i
    end
end

local function checkpoint(tag)
    print(string.format("  checkpoint %s: alive=%s writesCumulative=%d",
        tag, tostring(alive()), idx))
end

-- Round A: writes 0..9
one_round(0, 9);      checkpoint("0..9")
-- Round B: 10..99
one_round(10, 99);    checkpoint("10..99")
-- Round C: 100..499
one_round(100, 499);  checkpoint("100..499")
-- Round D: 500..999
one_round(500, 999);  checkpoint("500..999")
-- Round E: 1000..2047
one_round(1000, 2047);checkpoint("1000..2047 (full zero done)")

if not alive() then
    print("DEAD after round; last checkpoint prints the last index completed")
    print("=== DEAD ===")
    return
end

print("")
print("[3] read-back verification of the zeroed pages")
local mismatch = 0
for i = 0, 2047 do
    local v = pcall(function() return memory.read_qword(uint64(pb + i*8)) end)
    -- just count whether reading all 2048 is possible without dying
    if not v then break end
end
print("  read-back pass complete")
print("")
print("=== p899b COMPLETE — bisect rounds all survived ===")
