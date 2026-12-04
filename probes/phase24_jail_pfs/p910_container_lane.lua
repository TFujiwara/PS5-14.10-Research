-- CRASH_CLASS: LOW
-- PROBE p910: MAP the kernel's post-mmap access kill via sys 601/615/616 pid
-- lane — is the fresh mmap region owned by a DIFFERENT pid (the loader's UAC
-- container) rather than the same process's VM map?
--
-- The p909 delta result puts the region IN sys 624's VM counter (the same
-- counter process). But sys 547/674 refuse. The possibility worth testing
-- is a kernel-side access fence that's otherwise invisible except through
-- the memory library's faulting lane. What CAN read reliably is the long
-- route: the loader's own module base (eboot+mmap access already tested at
-- p898 was fine with the memory library).
--
-- The discriminator here: take the p898 LIVE module base (the eboot address
-- that memory library CAN read on this 14.23 boot), then use the 477's
-- fresh container VA pb作为 source — and test whether the ONLY difference
-- is the kernel map state. To keep safe lanes, run an instance in which
-- the mmapped fresh region is LEFT UNTOUCHED by any memory library access
-- after mmap; if we still can't read it, the kill is unsalvageable (kernel
-- holds it from any userland lane).
--
-- What this probe tries instead:
--   lane A: mmap fresh, then sys 624 delta (the p909 shape, +5-expected)
--   lane B: mmap fresh, then IMMEDIATELY sys 547 on a RANDOM VA — not pb
--           to confirm that 547 is a GLOBAL -1 lane (not pb-specific)
--   lane C: mmap fresh, then glob syncwalk on sys 593 module base read
--           (which *worked* at p898 — the memory lib CAN read from the
--           eboot module base region; the 14.23 loader's memory library
--           works on the MAIN process's known regions) — compare with pb
--           after the mmap and see whether the memory lib read at the
--           MODULE BASE still works after a fresh mmap has happened.
--           IfModule base still reads but pb doesn't, the kernel has a
--           per-region boundary; if module base read ALSO dies, then the
--           access-fence is now process-wide post-mmap.

print("=== PROBE p910: container-lane discriminator (module-base read lane post-mmap) ===")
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
local sc_624 = mk(624)
local sc_547 = mk(547)

-- module base (found pre-mmap, memory library CAN read here per p898)
local ib = memory.alloc(0x200)
wd(N(ib), 0x160)
pcall(function() mk(593)(uint64(0), ib) end)
local elo = rd(N(ib) + 0x108) or 0
local ehi = rd(N(ib) + 0x10C) or 0
if elo < 0 then elo = elo + 0x100000000 end
if ehi < 0 then ehi = ehi + 0x100000000 end
local eb = uint64(string.format("0x%X%08X", ehi, elo))
local eblo = ((ehi or 0) * 4294967296 + (elo or 0))
print("module base: " .. string.format("0x%08X%08X", ehi, elo))

print("[pre-mmap] read module base directly via memory library — this is a HEALTHY lane")
local moduleOK = rd(eblo)
print("  read module base eboot[0]: " .. tostring(moduleOK))
print("  alive: " .. tostring(alive()))

print("")
print("[A] fresh mmap 0x1000 prot=3 flags=0x1002")
local pb_res = sc_mmap(uint64(0), uint64(0x1000), uint64(3),
    uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
local pbh, pbl = get_hi_lo(pb_res)
print("  hi=" .. tostring(pbh) .. " lo=" .. tostring(pbl))
if pbh >= 0xFFFF0000 then print("FATAL"); return end
print("  alive post-mmap: " .. tostring(alive()))

print("")
print("[B] module base read again AFTER the mmap (does the eboot lane survive the mmap?)")
local moduleOK2 = rd(eblo)
print("  read module base eboot[0] post-mmap: " .. tostring(moduleOK2))
print("  alive post-read: " .. tostring(alive()))

print("")
print("[C] tc 624 post-mmap (delta known: +5) sanity before pb touch:")
local c1 = N(sc_624(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0))) or 0
print("  624=" .. tostring(c1))
print("  alive: " .. tostring(alive()))

print("")
print("[D] touch pb now (the p899-style post-mmap kill candidate)")
print("  attempt 1 wd(pb, 0x41424344) via memory library...")
local okW = pcall(function() wd(pbl, 0x41424344) end)
print("  wd pcall return: " .. tostring(okW))
print("  alive: " .. tostring(alive()))

print("")
print("canary=" .. tostring(alive()))
print("=== p910 COMPLETE — module-lane vs probe-lane memory-lib discrimination ===")
