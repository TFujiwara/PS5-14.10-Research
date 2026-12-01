-- CRASH_CLASS: MODERATE
-- PROBE N3c: kill attribution — the E2 family shapes isolated, one call
-- per candidate, all under installed SIG_IGN, with a write-marker BEFORE
-- and AFTER each call so the capture names the killer even if the
-- process dies (the LAST marker without its "after" is the killing call).
--
-- Context: N3 died mid-E2 (547/588/628 shapes); N3b survived the same
-- family in another order with -1 rules. This probe isolates each shape
-- with a beacon-like stdout marker: the last line present in the output
-- is the shape that killed the process.

print("=== PROBE N3c: E2 kill attribution ===")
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

local sc_sig = make_syscall(416)
local act = memory.alloc(256)
memory.write_qword(act, 1)
local r
pcall(function() r = to_num(sc_sig(12, uint64(act), uint64(0))) end)
print("SIGSYS ignore: " .. hexn(r))

-- get a real module base for the owned 547 shape
local sc593 = make_syscall(593)
local info = memory.alloc(0x200)
memory.write_dword(info, 0x160)
pcall(function() sc593(uint64(0x31), uint64(info)) end)
local lo, hi = 0, 0
pcall(function() lo = to_num(memory.read_dword(info + 0x108)) end)
pcall(function() hi = to_num(memory.read_dword(info + 0x10C)) end)
local owned = (hi * 4294967296) + lo
print("owned module base: " .. hexn(owned))
print("")

-- the isolation cases (the exact shapes from N3 E2, new order, guarded)
local q = memory.alloc(8)

-- C1: 547 owned first (known-safe from N3b)
print("C1-pre  547 owned module base")
local sc547 = make_syscall(547)
local rv1
pcall(function() rv1 = to_num(sc547(uint64(owned), uint64(q))) end)
print("C1-post 547-owned rv=" .. hexn(rv1))

-- C2: 547 zeros (N3b says -1, alive)
print("C2-pre  547 zeros")
local rv2
pcall(function() rv2 = to_num(sc547(uint64(0), uint64(q))) end)
print("C2-post 547-zeros rv=" .. hexn(rv2))

-- C3: 547 with unowned kernel-range VA (14.10 lived at -1 too; now?)
print("C3-pre  547 kernel-range 0xFFFFFFFF91xxxxxx")
local rv3
pcall(function() rv3 = to_num(sc547(uint64(0xFFFFFFFFF91), uint64(q))) end)
print("C3-post 547-kernel rv=" .. hexn(rv3))

-- C4: 588 with zeros (N3b -1 alive)
print("C4-pre  588 zeros")
local sc588 = make_syscall(588)
local rv4
pcall(function() rv4 = to_num(sc588(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0))) end)
print("C4-post 588-zeros rv=" .. hexn(rv4))

-- C5: 588 with owned base in arg chain
print("C5-pre  588 owned")
local rv5
pcall(function() rv5 = to_num(sc588(uint64(owned), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0))) end)
print("C5-post 588-owned rv=" .. hexn(rv5))

-- C6: 628 with fd=-1 zeros (N3b -1 alive)
print("C6-pre  628 fd=-1 zeros")
local sc628 = make_syscall(628)
local rv6
pcall(function() rv6 = to_num(sc628(uint64(4294967295), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0))) end)
print("C6-post 628-fdd-1 rv=" .. hexn(rv6))

-- C7: 628 with an open fd and real path? (dmem fd open test: /dev/zero)
print("C7-pre  open /dev/zero + 628")
local sc_open = make_syscall(5)
local sc_close = make_syscall(6)
local zero_fd = -1
pcall(function() zero_fd = to_num(sc_open("/dev/zero", 0)) end)
print("C7a /dev/zero fd=" .. tostring(zero_fd))
if zero_fd >= 0 then
    local rv7
    pcall(function() rv7 = to_num(sc628(uint64(zero_fd), uint64(0x1000), uint64(0), uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))) end)
    print("C7b 628(fd) rv=" .. hexn(rv7))
    pcall(function() sc_close(uint64(zero_fd)) end)
end

print("C8-pre  628 fd=0")
local rv8
pcall(function() rv8 = to_num(sc628(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0))) end)
print("C8-post 628-fd0 rv=" .. hexn(rv8))

print("=== N3c complete (survived the isolated run) ===")
