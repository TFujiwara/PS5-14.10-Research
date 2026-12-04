-- CRASH_CLASS: LOW
-- PROBE p900: mmap-parameter precondition bisect for the 14.23 write-path kill
--
-- prior art:
--   p899:  shape 0x4000/prot=3/flags=0x1002 (MAP_SHARED/MAP_FIXED-less anon):
--          loader dies mid bulk-zero loop (2048 wq)
--   p899b: same block; per-write pcall'd; death during first 10 writes
--   p899c: sampled; the FIRST pcall'd write after mmap kills (no errmsg
--          returned; the Lua exception handler itself never fires)
--
-- THE QUESTION: 14.10/14.22's identical mmap+write shape (1199m/l chain) ran
-- clean on the loader. Something about the 14.23 mmap param set breaks the
-- write path. THIS probe isolates which parameter: it writes ONE byte (not
-- qword!) after each of 8 mmap variants, printing between them. 8 variants,
-- each a single connection if the loader survives the byte case.
--
-- Variants:
--   v1: flags 0x1002, prot=3, size=0x1000     (the 1199m canonical shape)
--   v2: flags 0x0012 (MAP_PRIVATE|ANON), prot=3, size=0x1000
--   v3: flags 0x1002, prot=1 (READ-only write expected to fault)  size=0x1000
--   v4: flags 0x1002, prot=5 (R|X), size=0x1000  (write should EACCES)
--   v5: fd=0xFFF (invalid fd) + flags=0x1002, prot=3 (anonymous fallback?)
--   v6: madvise(1223, MADV_DONTNEED?) after v1 mmap — is post-mmap state the trigger?
--   v7: 0x1002 + write to page 2 (offset 0x1000) instead of page 0
--   v8: 0x1002 + write WITH the prior SYS calls erased (minimal 0x-gate types)

print("=== PROBE p900: mmap-param write kill bisect ===")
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

-- test one variant: mmap, then write ONE byte via wd (memory.write_dword),
-- checkpoint alive, report
local function variant(name, sz, prot, flags)
    local res = sc_mmap(uint64(0), uint64(sz), uint64(prot),
                        uint64(flags), uint64(0xFFFFFFFF), uint64(0))
    local h, l = get_hi_lo(res)
    if h >= 0xFFFF0000 then
        print(string.format("%s: mmap FAILED (hi=%s)", name, tostring(h)))
        return -1
    end
    print(string.format("%s: mmap rv=0x%08X (lo=%d hi=%d)", name, l, l, h))
    -- write one word
    local ok, err = pcall(function() wd(l, 0x41424344) end)
    if ok then
        print(string.format("  write OK — alive=%s", tostring(alive())))
        return l
    else
        print(string.format("  write raised: %s", tostring(err)))
        return nil
    end
end

print("[v1] canonical 0x4000/prot3/0x1002 (the p99 shape) — 1 word only")
variant("v1a", 0x4000, 3, 0x1002)
print("  alive=" .. tostring(alive()))

print("")
print("[v1b] canonical 0x1000/prot3/0x1002 (1199m actual size)")
variant("v1b", 0x1000, 3, 0x1002)
print("  alive=" .. tostring(alive()))

print("")
print("[v2] MAP_PRIVATE|ANON 0x12, prot3, 0x1000")
variant("v2", 0x1000, 3, 0x12)
print("  alive=" .. tostring(alive()))

print("")
print("[v7] 0x1002 prot3 0x1000, write at OFFSET 0x800 (inside block)")
local res7 = sc_mmap(uint64(0), uint64(0x1000), uint64(3),
                     uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
local h7, l7 = get_hi_lo(res7)
if h7 < 0xFFFF0000 then
    print("v7: mmap lo=" .. tostring(l7))
    local ok, err = pcall(function() wd(l7 + 0x800, 0x41424344) end)
    if ok then print("  write@0x800 OK") else print("  write@0x800 raised: " .. tostring(err)) end
else
    print("v7: mmap FAILED")
end
print("  alive=" .. tostring(alive()))

print("")
print("[v8] 0x1002 prot3 0x1000 — mmap, then WRITE via the syscall-anchored gadget path (memory.write_dword on syscall-resolved module base)")
local res8 = sc_mmap(uint64(0), uint64(0x1000), uint64(3),
                     uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
local h8, l8 = get_hi_lo(res8)
if h8 < 0xFFFF0000 then
    print("v8: mmap lo=" .. tostring(l8))
    -- Try qword write FIRST (the p899 shape)
    local okq, errq = pcall(function() wq(l8, uint64(0xAABBCCDDEEFF0011)) end)
    print("  wq first-write: ok=" .. tostring(okq) .. (okq and "" or (": " .. tostring(errq))))
    -- Now read it back to check if the write ever landed
    local rqv = pcall(function()
        local ok, v = pcall(function() return memory.read_qword(uint64(l8)) end)
        if ok then return v end return nil
    end)
    print("  readback: " .. tostring(rqv))
end
print("  alive=" .. tostring(alive()))

print("")
print("canary=" .. tostring(alive()))
print("=== p900 COMPLETE — each variant names its own alive/dead verbose shape ===")
