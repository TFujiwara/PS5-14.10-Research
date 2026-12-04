-- CRASH_CLASS: LOW
-- PROBE p904: the 1199m-canonical counter/mmap shape on 14.23 (the shape that
-- ran on 14.10 without dying — the IDENTICAL code path used in the cache
-- fingerprint probes)
--
-- The p899-p903 series killed on every post-mmap access. But the SAME shapes
-- ran on 14.10 without dying in 1199m (before the 14.10 bench's own loader was
-- the same shape). The p902 syscall-lane says the kernel treats 477's fresh
-- mapping as un-recognized; p903 says gadget access dies too. One of the two
-- must be wrong about the 14.10-baseline comparison — this probe re-runs the
-- 1199m mmap+touch shapes EXACTLY as the 1199m file had them, on the 14.23
-- loader, no changes at all.
--
-- CTRL: 1199m's mmap had ctr_buf = mmap(0, 0x800000, 3, 0x1002, -1, 0) — the
-- 0x800000 size. p899's probe_block used 0x4000. If the kill ONLY hits the
-- 0x4000 shape, the 14.23 mmap-path has a size-split; if both die, 477's
-- mmap return is universally the kill anchor on 14.23 post-boot.
--
-- We pair this with the sysarch(SET_FSBASE) thread-lane to allow the child
-- thread's post-mmap access (the 1199m shape's measured-lane test) — because
-- a thread with an EXPLICIT TCB is the documented route the 14.10 harness
-- used to avoid loader-side Lua memory-lib faults.

print("=== PROBE p904: 1199m canonical shape replay on 14.23 ===")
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

local sa = memory.alloc(0x20)
wd(N(sa), 1); wd(N(sa)+8, 0); wd(N(sa)+16, 0)
pcall(function() mk(416)(uint64(11), sa, uint64(0)) end)
pcall(function() mk(416)(uint64(12), sa, uint64(0)) end)

local sc_mmap = mk(477)

print("[1] 1199m canonical: ctr_buf = mmap(0, 0x800000, 3, 0x1002, -1, 0)")
local ctr_buf = sc_mmap(uint64(0), uint64(0x800000), uint64(3),
    uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
local cbh, cbl = get_hi_lo(ctr_buf)
print("  hi=" .. tostring(cbh) .. " lo=" .. tostring(cbl))
if cbh >= 0xFFFF0000 then print("FATAL ctr mmap (1199m size)"); return end
local ctr_base = cbl
print("  ctr_base=" .. ctr_base .. " (1199m shape)")
print("  alive: " .. tostring(alive()))

-- sysarch TCB lane: a real unique CB for the counters
print("[2] sysarch(129, SET_FSBASE) on a fake TCB (1199m shape line-by-line)")
local tcb = memory.alloc(0x1000)
local tcb_a = N(tcb)
for i = 0, 0xFFC, 4 do wd(tcb_a + i, 0) end
for i = 0, 0xFF8, 8 do wq(tcb_a + i, uint64(tcb_a)) end
local fs_ptr = memory.alloc(8)
wq(N(fs_ptr), uint64(tcb_a))
print("  fs_ptr points to self-referencing TCB = " .. tostring(tcb_a))
print("  alive: " .. tostring(alive()))

-- The 1199m shape uses the ACS via syscall gadget chain — but we want the
-- memory-library access on ctr_base (fcall getpid sanity FIRST)
print("[3] fcall getpid sanity (must be " .. tostring(pid) .. ")")
local pid2 = N(native.fcall_with_rax(stub, 20))
print("  getpid=" .. tostring(pid2))
print("  alive: " .. tostring(alive()))

-- The post-mmap access through the 1199m shape (still no thr_new!)
print("[4] touch ctr_base (main thread, no thr_new) — 1-word write via memory wd")
pcall(function() wd(ctr_base, 0x41414141) end)
print("  alive after write wd: " .. tostring(alive()))

local cr1 = rd(ctr_base)
print("  readback wd result: " .. tostring(cr1))

print("[5] sys 547 on ctr_base (is the 1199m-sized mapping recognized?)")
local qbuf = memory.alloc(0x100)
for i = 0, 0x100, 4 do wd(N(qbuf) + i, 0) end
local rv547 = nil
local ok547 = pcall(function() rv547 = N(mk(547)(uint64(ctr_base), uint64(N(qbuf)))) end)
print("  547 ok=" .. tostring(ok547) .. " rv=" .. tostring(rv547))
print("  alive: " .. tostring(alive()))

print("")
print("canary=" .. tostring(alive()))
print("=== p904 COMPLETE — 1199m shape vs 14.23 loader check ===")
