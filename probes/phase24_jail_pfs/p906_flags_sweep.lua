-- CRASH_CLASS: LOW
-- PROBE p906: mmap-flags bisect — do OTHER 477 flag values produce a
-- RECOGNIZED region (i.e. one sys 547 accepts AND memory-library able to touch)?
--
-- prior law: on 14.23 every 0x1002-shape region is sys 547-invisible and every
-- mem-lib access on it kills (p899-p905 x6 boots). p898's eboot module access
-- (via dynlib base) works fine, so the kill is confined to the mmapped region.
-- The probe: sweep 5 flag variants, one round each, only TOUCH after a
-- successful 547 or as a checkpoint (and 547 with a *fresh* mmap kernel charged).
--
-- This is the definitive narrowing of whether 14.23's mmap path is generally
-- broken or only for flags=0x1002 (the canonical loader shape).

print("=== PROBE p906: 477 flags sweep (14.23 mmap shape relay) ===")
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
local sc_547 = mk(547)

-- Each variant: mmap, immediately 547 on the returned VA, and separately
-- a checkpoint; mem-lib touch only in terms of a read (not a write) for the
-- one variant that 547 accepts.
local flags_list = { 0x1002, 0x12, 0x02, 0x1000, 0x32 }

for _, flags in ipairs(flags_list) do
    print(string.format("---- mmap flags=0x%X (sz 0x1000, prot=3) ----", flags))
    local res = sc_mmap(uint64(0), uint64(0x1000), uint64(3),
        uint64(flags), uint64(0xFFFFFFFF), uint64(0))
    local h, l = get_hi_lo(res)
    if h >= 0xFFFF0000 then
        print("  mmap FAILED (h=" .. tostring(h) .. ") — no test")
    else
        print("  mmap OK: lo=" .. tostring(l) .. " hi=" .. tostring(h))
        local qbuf = memory.alloc(0x100)
        for i = 0, 0xFF, 4 do wd(N(qbuf) + i, 0) end
        local ok547, rv547 = pcall(function() return N(sc_547(uint64(l), uint64(N(qbuf)))) end)
        print("  547 = " .. tostring(rv547) .. " (0x101 means 'not recognized by kernel VM' family; -1 similar; a positive value means recognized)")
        -- alternate quick check: whether the 547-recognized record has any nonzero prototype byte
        if ok547 and rv547 and rv547 >= 0 then
            local prot0 = rd(N(qbuf))
            print("  pvprot(first dword) = " .. tostring(prot0))
        end
        print("  alive: " .. tostring(alive()))
    end
end

print("")
print("canary=" .. tostring(alive()))
print("=== p906 COMPLETE — 477 flag sweep on 14.23 ===")
