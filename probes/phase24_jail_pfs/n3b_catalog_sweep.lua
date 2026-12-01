-- CRASH_CLASS: MODERATE
-- PROBE N3b: 14.23 Sony catalog sweep, REORDERED (batch first, memory last
-- with owned shapes, lethal last under verified SIG_IGN)
--
-- Context: N3 (partial kill) — 587 law carried, memory-family (547 zero-
-- shape) KILLS on 14.23. This sweep resumes E4 (batch 661-670, never
-- reached) FIRST under the assumption the batch shapes are live, then
-- the mount/object family, and the memory family LAST using ranges we
-- OWN (547 against 593 module bases instead of zeros).

print("=== PROBE N3b: 14.23 sweep (reordered) ===")
print("")

syscall.resolve({
    sc_getpid=20, sc_open=5, sc_close=6, sc_read=3,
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
local sc_pid = make_syscall(20)
local pid = to_num(sc_pid())

local sc_sig = make_syscall(416)
local act = memory.alloc(256)
memory.write_qword(act, 1)
local r
pcall(function() r = to_num(sc_sig(12, uint64(act), uint64(0))) end)
print(string.format("SIGSYS ignore: %s (verified-installed)", hexn(r)))

local function probe(num, name, callfn)
    local sc = make_syscall(num)
    local ok, rv, extra = pcall(callfn, sc)
    if not ok then
        print(string.format("  %3d %-34s pcall-fail (%s)", num, name, tostring(rv):sub(1,60)))
        return
    end
    print(string.format("  %3d %-34s rv=%s%s", num, name, hexn(rv), extra or ""))
end

print("--- B1: batch family (661-670, never reached in N3) ---")
local ids = memory.alloc(128)
local states = memory.alloc(128)
for i = 0, 127, 4 do memory.write_dword(states + i, 0) end
probe(670, "aio init(zeros)", function(sc)
    return to_num(sc(uint64(0), uint64(0)))
end)
probe(669, "multi_submit(cmd=1, class=1, n=1)", function(sc)
    local reqs = memory.alloc(0x28)
    for i = 0, 0x27, 8 do memory.write_dword(reqs + i, 0) end
    return to_num(sc(uint64(1), uint64(reqs), uint64(1), uint64(1), uint64(ids)))
end)
probe(662, "multi_delete(ids_selfmade,N=4)", function(sc)
    memory.write_dword(ids, 2) memory.write_dword(ids + 4, 3)
    memory.write_dword(ids + 8, 4) memory.write_dword(ids + 12, 5)
    for i = 0, 15, 4 do memory.write_dword(states + i, 0) end
    return to_num(sc(uint64(ids), uint64(4), uint64(states)))
end)
probe(664, "multi_poll(ids,N=4)", function(sc)
    return to_num(sc(uint64(ids), uint64(4), uint64(states)))
end)
probe(666, "multi_cancel(ids,N=4)", function(sc)
    return to_num(sc(uint64(ids), uint64(4)))
end)
probe(663, "batch six-zeros", function(sc)
    return to_num(sc(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)))
end)

print("--- B2: object/mount family ---")
for _, n in ipairs({627, 629, 630}) do
    probe(n, "mnt zeros", function(sc)
        return to_num(sc(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)))
    end)
end
probe(631, "mount zeros", function(sc)
    return to_num(sc(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)))
end)
probe(601, "proc-control cmd 0x00 (self)", function(sc)
    local b2 = memory.alloc(0x110)
    return to_num(sc(uint64(0x00), uint64(pid), uint64(b2)))
end)
probe(608, "dynlib_get_info_ex(0x31, 0)", function(sc)
    local info = memory.alloc(0x200)
    return to_num(sc(uint64(0x31), uint64(0), uint64(info)))
end)

print("--- B3: memory family LAST, owned shapes only ---")
-- use a REAL readable base from N2 (eboot-ish 0x8099e8000 from 593 tables)
-- 547 with a valid pointer
local sc593 = make_syscall(593)
local info = memory.alloc(0x200)
memory.write_dword(info, 0x160)
pcall(function() sc593(uint64(0x31), uint64(info)) end)
local lo = 0; local hi = 0
pcall(function() lo = to_num(memory.read_dword(info + 0x108)) end
)
pcall(function() hi = to_num(memory.read_dword(info + 0x10C)) end)
local modbase_addr = (hi * 4294967296) + lo  -- lua5.1 64-bit math via numbers
probe(547, "qmp(owned module base)", function(sc)
    local q = memory.alloc(8)
    return to_num(sc(uint64(modbase_addr), uint64(q)))
end)
probe(547, "qmp(zeros - KNOWN-LETHAL, LAST)", function(sc)
    local q = memory.alloc(8)
    return to_num(sc(uint64(0), uint64(q)))
end)
probe(588, "dmem protect zeros (LAST)", function(sc)
    return to_num(sc(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)))
end)
probe(628, "mmap_dmem zeros (LAST)", function(sc)
    return to_num(sc(uint64(4294967295), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)))
end)

print("--- B4: lethal-suspect range (under SIG_IGN) ---")
for _, n in ipairs({665, 668, 677, 678, 679}) do
    probe(n, "six-zeros lethality", function(sc)
        return to_num(sc(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)))
    end)
end

print("")
print("=== N3b complete ===")
