-- CRASH_CLASS: LOW
-- PROBE N2: 14.23 syscall/sysenv baseline (loader vehicle, 9026)
--
-- Context: N1 (2026-12-01) proved the loader vehicle runs Lua inside the
-- game process on 14.23 and the /mnt sandbox tree is closed (-1 all).
-- This probe re-baselines the bank's syscall catalog on the new firmware:
-- identity, module bases, the classic lethal/nosys roles, and boundary
-- syscalls that worked on 14.10 (622 family, 627-630, 674 with two arg
-- shapes, fault-oracle entry).
--
-- Prior art: the 14.10 bank catalog lives in docs/ATTACK_SURFACE.md and
-- results/INDEX.md (55a/55e/55f/1335a etc); this probe is that catalog
-- re-run through the loader on 14.23.

print("=== PROBE N2: 14.23 syscall baseline ===")
print("")

syscall.resolve({
    sc_getpid = 20, sc_open = 5, sc_close = 6, sc_read = 3,
    sc_getdents = 272, sc_fstat = 189, sc_sysarch = 165,
})

local function to_num(v)
    if type(v) == "table" and v.tonumber then return v:tonumber() end
    return tonumber(v) or 0
end
local function make_syscall(num)
    local t = {}
    for k, v in pairs(syscall.pipe) do t[k] = v end
    t.syscall_no = num
    setmetatable(t, getmetatable(syscall.pipe))
    return t
end
local function hexn(v) return string.format("0x%x", to_num(v)) end

-- A: identity
print("--- A: identity ---")
local sc_pid = make_syscall(20)
print("  getpid = " .. to_num(sc_pid()))
print("")

-- B: open/getdents on the interesting paths (from N1: /app0 live)
print("--- B: /app0 module base (dynlib_get_info 593) ---")
local sc_info = make_syscall(593)
local handles = {0x31, 0x32, 0x33, 0x34, 0x35}
for _, h in ipairs(handles) do
    local info = memory.alloc(0x200)
    for i = 0, 0x1ff, 4 do memory.write_dword(info + i, 0) end
    memory.write_dword(info, 0x160)
    local ok = pcall(function() sc_info(uint64(h), info) end)
    local text_lo = nil
    local okr, v = pcall(function() return memory.read_dword(info + 0x108) end)
    if okr then text_lo = to_num(v) end
    local okr2, v2 = pcall(function() return memory.read_dword(info + 0x10C) end)
    if okr2 then text_hi = to_num(v2) end
    if text_lo and text_lo ~= 0 then
        print(string.format("  handle 0x%x: ok=%s text=0x%x%08x", h, tostring(ok), text_hi, text_lo))
    else
        print(string.format("  handle 0x%x: ok=%s text_lo=0", h, tostring(ok)))
    end
end
print("")

-- C: the classic profile syscalls (kill-safe order: benign first)
print("--- C: classic catalog quick profile ---")
profiles = {
    {202, "sysctl(CTL_KERN_PROC self)", function(sc)
        local mib = memory.alloc(16)
        memory.write_dword(mib, 1); memory.write_dword(mib + 4, 14)
        memory.write_dword(mib + 8, 1); memory.write_dword(mib + 12, to_num(sc_pid()))
        local buf = memory.alloc(0x800)
        local oldlen = memory.alloc(8)
        memory.write_dword(oldlen, 0x800)
        return to_num(sc(uint64(mib), uint64(4), uint64(buf), uint64(oldlen), uint64(0), uint64(0)))
    end},
    {674, "sys 674 (vm-map, arg shape A: buf,0,size)", function(sc)
        local outbuf = memory.alloc(0x40000)
        local rv = 0
        pcall(function() rv = to_num(sc(uint64(outbuf), uint64(0), uint64(0x40000))) end)
        -- probe non-zero content in the first 4KB
        local nonzero = 0
        for i = 0, 0x1000 - 4, 4 do
            local ok, v = pcall(function() return memory.read_dword(outbuf + i) end)
            if ok and v and to_num(v) ~= 0 then nonzero = nonzero + 1 end
        end
        return rv, " nonzero_dwords=" .. nonzero
    end},
    {674, "sys 674 (arg shape B: 0,buf,size)", function(sc)
        local outbuf = memory.alloc(0x40000)
        local rv = 0
        pcall(function() rv = to_num(sc(uint64(0), uint64(outbuf), uint64(0x40000))) end)
        local nonzero = 0
        for i = 0, 0x1000 - 4, 4 do
            local ok, v = pcall(function() return memory.read_dword(outbuf + i) end)
            if ok and v and to_num(v) ~= 0 then nonzero = nonzero + 1 end
        end
        return rv, " nonzero_dwords=" .. nonzero
    end},
}
for _, p in ipairs(profiles) do
    local sc = make_syscall(p[1])
    local ok, rv, extra = pcall(p[3], sc)
    print(string.format("  sys %d %-40s ok=%s rv=%s%s", p[1], p[2], tostring(ok), tostring(rv), extra or ""))
end
print("")

-- D: the lethal-suspect family, carefully (each in pcall; loader survives)
print("--- D: 622 entry-check shape (1335a law) ---")
local sc622 = make_syscall(622)
for _, sz in ipairs({0x100, 0x40}) do
    local buf = memory.alloc(0x40)
    local rv = -999
    pcall(function() rv = to_num(sc622(uint64(0x200), uint64(0), uint64(buf), uint64(buf), uint64(sz), uint64(0))) end)
    print(string.format("  622 arg4=0x%x rv=%s buf0=0x%x", sz, hexn(rv), to_num(memory.read_dword(buf))))
end
print("")
print("=== N2 complete (identity/module/674-shapes/622 law) ===")
