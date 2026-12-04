-- CRASH_CLASS: LOW
-- PROBE p907: 547 CONTROL — does sys 547 recognize the module base (the
-- dynlib-resolved loader eboot at 0x79EDxxxx from p898)?
--
-- p899-p906 law: every 477 mmap shape on 14.23 is sys-547-invisible, and the
-- mem-lib access on the mapped region kills x6 boots. p902 showed syscalls
-- stay alive on the mapped region. p906 showed the flags DO NOT change
-- anything: no shape produces a 547-recognized region; 3 shapes mmap OK with
-- a fresh VA but 547 always -1; 2 shapes fail with 0xFFFFFFFFFFFFFFFF enums.
--
-- p908 asks: does 477's shape return mmap in a DIFFERENT container that
-- 547 never sees, and which region does 547 actually recognize on 14.23?
-- This p907 probes a CONTROL: the dynlib module base (already banked as
-- readable by memory library p898 at 0x79EDC000, no mmap call done at all)
-- returned by SYS 593 — a *pre-existing* mapped region (not via sys 477).
--
-- If 547 on THAT class of region also -1s → sys 547 is dead on 14.23
-- (different failure mode, nothing to do with 477)
-- If 547 returns THE prot, then the 477-mapped is the exclusive un-visible
-- path, and the mem-lib kill is POST-MMAP, which is the specific kernel-side
-- fence.

print("=== PROBE p907: sys 547 on NON-477 mapped regions (module base control) ===")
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

local sc_547 = mk(547)

local function dump_prot(addr, label)
    local qbuf = memory.alloc(0x100)
    for i = 0, 0xFF, 4 do wd(N(qbuf) + i, 0) end
    local ok547, rv547 = pcall(function() return N(sc_547(addr, uint64(N(qbuf)))) end)
    local first = rd(N(qbuf))
    local second = rd(N(qbuf) + 4)
    print(string.format("  %s @0x%08X: 547=%s prot1=%s prot2=%s",
        label, addr, tostring(rv547), tostring(first), tostring(second)))
    print("  alive: " .. tostring(alive()))
end

-- [1] module base via dynlib_get_info — banked as live at p898
print("[1] module base via dynlib_get_info (593) — the pre-existing mmap")
local ib = memory.alloc(0x200)
wd(N(ib), 0x160)
pcall(function() mk(593)(uint64(0), ib) end)
local elo = rd(N(ib) + 0x108) or 0
local ehi = rd(N(ib) + 0x10C) or 0
if elo < 0 then elo = elo + 0x100000000 end
if ehi < 0 then ehi = ehi + 0x100000000 end
local eblo = elo
print("  module base = 0x" .. string.format("%08X%08X", ehi, elo))
print("  (no sys 477 was called to create this region)")
dump_prot(eblo, "module-base page 0")
dump_prot(eblo + 0x1000, "module-base page +0x1000")

-- [2] a non-memory-library allocated heap buffer (memory.alloc path)
print("")
print("[2] memory.alloc(0x1000) — the loader's own allocator buffer")
local hbuf = memory.alloc(0x1000)
print("  alloc addr = " .. tostring(N(hbuf)))
dump_prot(N(hbuf), "heap alloc")

-- [3] a mid-range arbitrary address that IS the loader's own code seg
print("")
print("[3] the module base's +0x100000 — same shape (already p898 readable)")
dump_prot(eblo + 0x100000, "module-base +0x100000")

print("")
print("canary=" .. tostring(alive()))
print("=== p907 COMPLETE — control-vs-477 547 recognition on 14.23 ===")
