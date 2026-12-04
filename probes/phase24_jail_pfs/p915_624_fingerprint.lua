-- CRASH_CLASS: LOW
-- PROBE p915: 624-delta fingerprint of sys-call shapes (kernel counting lane)
--
-- prior law (banked this campaign):
--   p909/p911: sys 624 delta = +5 exactly per canonical mmap (flags-0x1002
--               prot3 fresh mmap) — the VM-map event counter treated as a
--               delta oracle that survives even though the mapped region is
--               kernel-fenced for access
--   p899-p914: mmap region = mem-lib kill x 6 boots; thr_new = kill x 7 boots;
--               sys 547/572/573/674/473 hardened to -1 (no mem-lib access)
--
-- This probe counts 624 delta for EVERY symbolic kernel syscall that
-- userland can call safely on 14.23, one by one, building a per-syscall
-- vm-op fingerprint table. If ANY non-mmap shape moves 624 by > 0 (i.e.
-- allocates/destroys vm pages), that syscall is a userland kernel-visible
-- execution point measurable without a counter thread or gadget chain.
--
-- syscalls probed (healthy lane confirmed):
--   getpid (20), 585 (sandbox), 586 (dmem container), 587 (authid),
--   605 (workaround), 606 (devmode), 624 (itself), 625 (opmc_set_hw),
--   626 (opmc_get_hw), 643 (chicken_switches), 676 (cpumode_yield),
--   670 (aio_init), 671 (resource class) — all via syscall.pipe direct.
--
-- shapes measured: avg 624 delta of THREE calls per syscall, after a baseline
-- of 3 no-op reads to stabilize. Delta from 624 across the 3 calls after the
-- baseline tells us whether the syscall interacts with the vm_map.
--
-- output: syscall # / delta / note. If any shape returns non-zero, we follow
-- the delta lead to see if it can be turned into a page-level byte channel.

print("=== PROBE p915: 624-delta kernel fingerprint (no thread, no mmap) ===")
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

local sc_624 = mk(624)
local function r624()
    local ok, v = pcall(function() return N(sc_624(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0))) end)
    return ok and v or nil
end

-- read 624 baseline thrice
local b1 = r624(); local b2 = r624(); local b3 = r624()
local base = b3 or 0
print(string.format("[1] 624 baseline: %s, %s, %s  (base=%s)",
    tostring(b1), tostring(b2), tostring(b3), tostring(base)))
print("  alive: " .. tostring(alive()))

-- syscall battery / fingerprint table
local shapes = {
    {num = 20,   name = "getpid"},
    {num = 585,  name = "is_in_sandbox"},
    {num = 586,  name = "dmem_container"},
    {num = 587,  name = "get_authinfo"},
    {num = 605,  name = "workaround8849"},
    {num = 606,  name = "is_development_mode"},
    {num = 624,  name = "get_vm_map_timestamp"},
    {num = 625,  name = "opmc_set_hw"},
    {num = 626,  name = "opmc_get_hw"},
    {num = 643,  name = "chicken_switches"},
    {num = 670,  name = "aio_init"},
    {num = 671,  name = "get_page_table_stats"},
    {num = 676,  name = "cpumode_yield"},
}

print("")
print("[2] 624-delta per-syscall fingerprint (3 calls each)")
for _, s in ipairs(shapes) do
    local scn = mk(s.num)
    local d1, d2, d3
    local ok1, r1 = pcall(function() local v = scn(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)); return N(v) end)
    local a1 = r624()
    local ok2, r2 = pcall(function() local v = scn(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)); return N(v) end)
    local a2 = r624()
    local ok3, r3 = pcall(function() local v = scn(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)); return N(v) end)
    local a3 = r624()
    if a1 and base then d1 = a1 - base end
    if a2 and a1 then d2 = a2 - a1 end
    if a3 and a2 then d3 = a3 - a2 end
    local total = 0
    if d1 and d2 and d3 then total = d1 + d2 + d3 end
    print(string.format("  %s #%-4d (rv=%s, %s, %s): deltas %s %s %s  (total=%s)",
        s.name, s.num, tostring(r1), tostring(r2), tostring(r3),
        tostring(d1), tostring(d2), tostring(d3), tostring(total)))
    if not alive() then
        print("  (loader dead during this syscall)")
        print("=== DEAD ===")
        return
    end
end

print("")
print("canary=" .. tostring(alive()))
print("=== p915 COMPLETE — 624-delta per-syscall fingerprint (14.23) ===")
