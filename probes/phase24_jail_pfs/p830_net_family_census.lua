-- CRASH_CLASS: MODERATE
-- PROBE p830: netcontrol(99) / netgetiflist(125) / netabort(101) shape
-- census + the family's reachable handles
--
-- prior art:
--   SYSCALLS/HUNT_MATRIX.md - family UNGATED; netcontrol was audited in
--     P3 §5 as DoS/panic only with a lock-assert-in-copyin note
--   14.10 rows 361b-377a / docs/SYSTEM_SOCKETS_14_10.md - the system-
--     compositor sockets relate but are DIFFERENT from netcontrol.
--
-- Shape census for the three custom net syscalls on 14.23:
--   99 netcontrol narg=4  — command-dispatch (the audit's P3 shape)
--   101 netabort  narg=2  — abort paths on pending ops
--   125 netgetiflist narg=3 — interface-list dump (idx*0x1e0 arithmetic,
--     OOB-R5 verified the capacity clamp is per-record and present)
--
-- All shapes probed with the direction of MINIMAL side-effect: the
-- query calls (102 done; 125 next) plus netcontrol with discover-only
-- commands. NO panic-armed shapes: no mass-iteration, no batch ops.

print("=== PROBE P830: netcontrol(99)/netgetiflist(125)/netabort(101) shapes ===")
print("")

syscall.resolve({ sc_getpid = 20 })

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

local sc_getpid = make_syscall(20)
local sc_99   = make_syscall(99)   -- sys_netcontrol narg=4
local sc_101  = make_syscall(101)  -- sys_netabort   narg=2
local sc_125  = make_syscall(125)  -- sys_netgetiflist narg=3

print("pid = " .. to_num(sc_getpid))

-- A: netcontrol — the P3 doc says: cmd-dispatch, the 0xa0 clamp, malloc
--    zero-filled (M_NOWAIT|M_ZERO). Discover-only commands: a zeroed
--    argument struct with cmd=0 (the P3 audit said cmd=0 returns -1 or
--    an answer without side effect; the 8-op table with 0xa0 per op
--    means a single op is safe).
print("")
print("--- A. sys 99 netcontrol (zeroed args) ---")
local nc_buf = memory.alloc(0xA0)
for off = 0, 0xA0 - 8, 8 do memory.write_qword(nc_buf + off, 0) end
local outbuf = memory.alloc(0xA0)
for off = 0, 0xA0 - 8, 8 do memory.write_qword(outbuf + off, 0) end
local rv99 = nil
local ok99 = pcall(function()
    rv99 = to_num(sc_99(uint64(0), uint64(nc_buf), uint64(outbuf), uint64(0xA0)))
end)
local nonzero99 = 0
local dump99 = {}
for off = 0, 0xA0, 8 do
    local v = to_num(memory.read_qword(outbuf + off))
    if v ~= 0 then nonzero99 = nonzero99 + 1 end
    dump99[#dump99+1] = hexn(v)
end
print(string.format("  netcontrol(0,buf,out,0xA0): ok=%s rv=%s nonzero=%d",
    tostring(ok99), hexn(rv99 or -1), nonzero99))
print("  out[0..0xA0]: " .. table.concat(dump99, " "))
for off = 0, 0xA0, 8 do
    local v = to_num(memory.read_qword(outbuf + off))
    if v >= 0xFFFFFFFF80000000 and v <= 0xFFFFFFFFFFFFFFFF then
        print("  *** KERNEL-SHAPE @+0x" .. string.format("%x", off) .. ": " .. hexn(v))
    end
end

-- B: netgetiflist — the audit says capacity is per-record (0x1e0), the
--    earlier P2 note said "no byte-length check" but R5 corrected it.
--    Shape: (outbuf, capacity, out_count_ptr) per OOB-R5 note.
print("")
print("--- B. sys 125 netgetiflist ---")
local ifl_buf = memory.alloc(0x1E0 * 4)
for off = 0, 0x1E0 * 4 - 8, 8 do memory.write_qword(ifl_buf + off, 0) end
local cnt_buf = memory.alloc(4)
memory.write_dword(cnt_buf, 0)
local rv125, cnt125 = nil, 0
local ok125 = pcall(function()
    rv125 = to_num(sc_125(uint64(ifl_buf), uint64(4), uint64(cnt_buf)))
    cnt125 = to_num(memory.read_dword(cnt_buf))
end)
print(string.format("  netgetiflist(buf,4,cnt): ok=%s rv=%s count-out=%s",
    tostring(ok125), hexn(rv125 or -1), tostring(cnt125)))
if cnt125 > 0 and cnt125 < 100 then
    -- dump the first interface record's relevant fields
    local f1 = {}
    for off = 0, 0x1E0, 8 do
        local v = to_num(memory.read_qword(ifl_buf + off))
        if v ~= 0 then counter = counter + 1 end
        f1[#f1+1] = hexn(v)
    end
    print("  ifl[0..0x1E0]: " .. table.concat(f1, " "))
end

-- C: netabort — narg=2, shape unknown; try with a dummy pid/target
print("")
print("--- C. sys 101 netabort (self-pid, sig=0) ---")
local mypid = to_num(sc_getpid)
local rv101 = nil
local ok101 = pcall(function()
    rv101 = to_num(sc_101(uint64(mypid), uint64(0)))
end)
print(string.format("  netabort(self,0): ok=%s rv=%s", tostring(ok101), hexn(rv101 or -1)))

print("")
print("=== P830 complete ===")
