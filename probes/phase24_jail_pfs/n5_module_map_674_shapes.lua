-- CRASH_CLASS: LOW
-- PROBE N5: 14.23 process VM self-map inventory via 593 deep + 622/649
-- plus collect the full device-tree row set for the ledger.
--
-- N2/N3/N3b established the 14.23 surface; N4/N4b established the
-- gadget instrument is blocked by the XOM of module .text (same law).
-- THIS probe fills the remaining piece that IS reachable from the
-- vehicle: the full module inventory (dynlib_get_info across the whole
-- handle space), which feeds the 14.23 map of the address space for any
-- future vehicle work, and re-run of N2 sys 674 shapes to check if the
-- gate is arg-shape-dependent rather than absolute.

print("=== PROBE N5: 14.23 module map + 674 shape retest ===")
print("")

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

local sc593 = make_syscall(593)
local sc674 = make_syscall(674)

print("--- A: full module inventory (593 across handle space) ---")
local count = 0
local hx = {}
for h = 1, 255 do
    local info = memory.alloc(0x200)
    memory.write_dword(info, 0x160)
    local ok = pcall(function() sc593(uint64(h), uint64(info)) end)
    if ok then
        local lo, hi = 0, 0
        pcall(function() lo = to_num(memory.read_dword(info + 0x108)) end)
        pcall(function() hi = to_num(memory.read_dword(info + 0x10C)) end)
        if lo ~= 0 or hi ~= 0 then
            count = count + 1
            local line = string.format("  h=0x%x text=0x%x%08x", h, hi, lo)
            print(line)
            hx[#hx + 1] = line
        end
    end
end
print("  total modules readable: " .. count)
print("")

-- B: 674 with the EXACT 14.10 arg shapes from the bank rows (55e used
-- sys 674(outbuf, cmd=0, size) - our N2 tested (buf,0,size) and
-- (0,buf,size). Retest with (buf,size) 2-arg shape and 4-arg shape.
print("--- B: sys 674 shape-hunt (the N2 gate may be arg-shaped) ---")
local shapes = {
    {2, "674(buf, size) 2-arg", {0x40000}},
    {3, "674(buf, 0, size)", {0x40000, 0}},
    {4, "674(buf, 0, size, 0)", {0x40000, 0, 0}},
}
for _, sh in ipairs(shapes) do
    local outbuf = memory.alloc(sh[3][1])
    local rv, nz = 0, 0
    pcall(function()
        if #sh[3] == 1 then rv = to_num(sc674(uint64(outbuf), uint64(sh[3][1])))
        elseif #sh[3] == 2 then rv = to_num(sc674(uint64(outbuf), uint64(sh[3][2]), uint64(sh[3][1])))
        else rv = to_num(sc674(uint64(outbuf), uint64(sh[3][2]), uint64(sh[3][1]), uint64(0))) end
    end)
    for i = 0, 0x4000 - 4, 4 do
        local ok, v = pcall(function() return memory.read_dword(outbuf + i) end)
        if ok and v and to_num(v) ~= 0 then nz = nz + 1 end
    end
    print(string.format("  %-24s rv=%s nonzero=%d/%d dwords", sh[2], hexn(rv), nz, 0x4000 / 4))
end
print("")

-- C: sys 649/676/677 - the tail family we've never called on 14.23 in the
-- N3b sweep (only 677/678/679). 649 DYLD function tables were a 14.10 row.
print("--- C: tail syscalls (649, 676) ---")
for _, n in ipairs({649, 676}) do
    local sc = make_syscall(n)
    local rv = 0
    pcall(function() rv = to_num(sc(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0))) end)
    print(string.format("  sys %d zeros: rv=%s", n, hexn(rv)))
end

print("")
print("=== N5 complete ===")
