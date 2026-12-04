-- CRASH_CLASS: LOW
-- PROBE p902: mmap-observation WITHOUT memory-library access
--
-- prior art:
--   p899/p899b/p899c/p900/p901: after a 0x1002-flags mmap on 14.23, BOTH
--     memory.read_dword AND memory.write_dword die before returning; the
--     mmap itself returns clean rv. 1199m/1199l-run used the same shape on
--     14.10 loader and was fine.
--   p898: the LIVE gadget derivation (memory reads over live 2MB module)
--     worked clean ON THE SAME LOADER, SAME SESSION. So memory accesses
--     over MODULE-BASED memory work. The failure is specific to fresh
--     mmap-backed pages.
--
-- THIS probe: mmap, then map the returned address ONLY BY SYSCALL OBSERVATION
-- —lop sys 547 query_memory_protection and sys 674 virtual_query_all against
-- the mmap'd address; then sys 624 timestamp; then sys 585 is_in_sandbox —
-- all syscalls WITHOUT touching memory.read/write over the fresh region.
-- If syscalls with the address as an INPUT work (kernel index lookups on
-- its own page tables), we learn What the kernel thinks of the region.
-- Then: mmap ANOTHER region and read/write it with fcall_with_rax anchored
-- gadget path (the 1199 chain-shape read) instead of the Lua memory library.
-- If the gadget path also dies, the kernel kills the access itself — that
-- IS kernel-level semantics, reachable for diagnosis and possibly a
-- page-granular fault oracle. If the gadget path survives, the kill is
-- INSIDE the Lua memory library's own C code on 14.23 — a userland loader
-- bug; kernel is fine and the p899 series is a UX trap.

print("=== PROBE p902: mmap observation via SYSCALLS only ===")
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

print("[1] mmap 0x4000 prot=3 flags=0x1002")
local sc_mmap = mk(477)
local pb_res = sc_mmap(uint64(0), uint64(0x4000), uint64(3),
    uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
local pbh, pbl = get_hi_lo(pb_res)
print("  hi=" .. tostring(pbh) .. " lo=" .. tostring(pbl) .. " pb=" .. tostring(pbl))
if pbh >= 0xFFFF0000 then print("FATAL mmap"); return end
local pb = pbl
print("  alive: " .. tostring(alive()))

-- ===== syscall observation lane (no memory library access on pb) =====
print("")
print("[2] sys 547 query_memory_protection on the mmap'd VA")
local qbuf = memory.alloc(0x100)
for i = 0, 0x100, 4 do wd(N(qbuf) + i, 0) end
local rv547 = nil
local ok547 = pcall(function() rv547 = N(mk(547)(uint64(pb), uint64(N(qbuf)))) end)
print("  547 ok=" .. tostring(ok547) .. " rv=" .. tostring(rv547)
      .. (ok547 and (" prot-record-first-dword=" .. tostring(rd(N(qbuf))) ) or ""))
print("  alive: " .. tostring(alive()))

print("")
print("[3] sys 624 get_vm_map_timestamp")
local rv624 = nil
local ok624 = pcall(function() rv624 = N(mk(624)(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0))) end)
print("  624 ok=" .. tostring(ok624) .. " rv=" .. tostring(rv624))
print("  alive: " .. tostring(alive()))

print("")
print("[4] sys 585 is_in_sandbox (sanity)")
local rv585 = nil
local ok585 = pcall(function() rv585 = N(mk(585)(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0))) end)
print("  585 ok=" .. tostring(ok585) .. " rv=" .. tostring(rv585))
print("  alive: " .. tostring(alive()))

print("")
print("[5] sys 572 virtual_query (self, addr=pb)")
local q572 = memory.alloc(0x200)
for i = 0, 0x200, 4 do wd(N(q572) + i, 0) end
local rv572 = nil
local ok572 = pcall(function() rv572 = N(mk(572)(uint64(pb), uint64(N(q572)), uint64(0x48), uint64(0), uint64(0), uint64(0))) end)
print("  572 ok=" .. tostring(ok572) .. " rv=" .. tostring(rv572))
if ok572 then
    -- print the 0x48 record (not touching pb pages)
    for i = 0, 0x48 - 8, 8 do
        local vq = pcall(function()
            local ok2, v2 = pcall(function() return memory.read_qword(uint64(N(q572) + i)) end)
            if ok2 then return v2 end return nil
        end)
        local hv, lv = get_hi_lo(vq or 0)
        print(string.format("    q572+%02X = 0x%016X", i, (hv or 0) * 4294967296 + (lv or 0)))
    end
end
print("  alive: " .. tostring(alive()))

print("")
print("[6] UNMAPPED-neighborhood 547 probe at pb+0x4000 (guard fiction check)")
local q6b = memory.alloc(0x100)
for i = 0, 0x100, 4 do wd(N(q6b) + i, 0) end
local rv547b = nil
local ok547b = pcall(function() rv547b = N(mk(547)(uint64(pb + 0x4000), uint64(N(q6b)))) end)
print("  547(pb+0x4000) ok=" .. tostring(ok547b) .. " rv=" .. tostring(rv547b))
print("  alive: " .. tostring(alive()))

print("")
print("[7] THOROUGH: does a plain fcall_with_rax(getpid) still work here? (that is the memory.library-free touchstone)")
local rv_pid = N(native.fcall_with_rax(stub, 20))
print("  getpid via fcall_with_rax = " .. tostring(rv_pid) .. " (expected=" .. tostring(pid) .. ")")
print("  alive: " .. tostring(alive()))

print("")
print("canary=" .. tostring(alive()))
print("=== p902 COMPLETE — syscall lane observation only ===")
