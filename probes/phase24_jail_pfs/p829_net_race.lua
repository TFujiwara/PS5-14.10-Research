-- CRASH_CLASS: MODERATE
-- PROBE p829: net-family race test — getsockinfo(102) churn vs close()
--
-- prior art:
--   SYSCALLS/HUNT_MATRIX.md: the net family (99/101/102/113/125/141)
--     is UNGATED; netgetsockinfo OOB-R5 said safe single-threaded
--     (capacity threaded, written < capacity checked, clamped at
--     0xc40); the RACE-gated hazards were scope-excluded and this is
--     the first device test of them.
--   docs/DEVICE_IOCTL_14_10.md: the game can open /dev sockets freely
--     (the 32M ioctl sweep measured them).
--   14.10 rows 52a/53b: AF_ROUTE/netgetsockinfo return clean data; the
--     race window was never probed.
--
-- netgetsockinfo's lock-drop shape (HUNT_MATRIX): reads socket info
-- into a bounded caller buffer, clamped 0xc40, per-record 0xa0. If
-- close() frees the socket between the info-lookup and the record
-- copy-out, the copy-out reads FREED socket memory — a UAF READ that
-- can leak freed-heap bytes (kernel pointer candidates) into userland.
--
-- Device test: 2 threads:
--   main: hammers getsockinfo on fd X
--   child (thr_new ROP): closes fd X in a tight loop
-- The discriminator: any record copy that DOESN'T match the fresh
-- record is potentially freed-heap content.
--
-- The loader child-thread machinery (prim_thread) can run ROP chains
-- — reused verbatim from lapse (thr_new spawns, longjmp, syscall
-- chains).

print("=== PROBE P829: net-race getsockinfo vs close ===")
print("")

syscall.resolve({
    sc_getpid = 20,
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

local sc_getpid = make_syscall(20)
local sc_socket = make_syscall(97)     -- AF_INET=2, SOCK_STREAM=1
local sc_close  = make_syscall(6)
-- custom net family:
local sc_102 = make_syscall(102)       -- sys_netgetsockinfo
local sc_99  = make_syscall(99)        -- sys_netcontrol
local sc_101 = make_syscall(101)       -- sys_netabort

print("pid = " .. to_num(sc_getpid()))

local sockpair = memory.alloc(8)
local okpair = pcall(function()
    local r = sc_socket(2, 1, 0)   -- AF_INET, SOCK_STREAM (TCP)
    return to_num(r)
end)
local fd = nil
pcall(function() fd = to_num(sc_socket(2, 1, 0)) end)
print("socket fd = " .. tostring(fd))
if not fd or fd < 0 or fd > 100 then
    print("!! cannot create test fd")
    print("=== P829 complete (abort) ===")
    return
end

-- netgetsockinfo(102) shape: narg=4 per SYSCALLS.
-- guess 1: (fd, buf, len, flags) — try with a 4KB buf.
-- guess 2: (fd, buf, len) — 3-arg if wrapping pads.
local INFOBUFSZ = 0x1000
local info_buf = memory.alloc(INFOBUFSZ)
local info_len = memory.alloc(8)
memory.write_qword(info_len, INFOBUFSZ)

print("")
print("--- baseline getsockinfo on fresh fd ---")
-- layout A: (fd, buf, len, flags)
local rvA = nil
local okA = pcall(function()
    rvA = to_num(sc_102(uint64(fd), uint64(info_buf), uint64(INFOBUFSZ), uint64(0)))
end)
local nonzeroA = 0
local dumpA = {}
for off = 0, 0xA0, 8 do
    local v = to_num(memory.read_qword(info_buf + off))
    if v ~= 0 then nonzeroA = nonzeroA + 1 end
    dumpA[#dumpA+1] = hexn(v)
end
print("  layoutA (fd,buf,len,0): ok=" .. tostring(okA) .. " rv=" .. hexn(rvA or -1) .. " nonzero=" .. nonzeroA)
print("  dumpA[0..0xA0]: " .. table.concat(dumpA, " "))
if nonzeroA == 0 then
    -- layout B: (buf, len, fd, flags) or (buf, fd, len, flags)
    print("  -> trying layoutB (buf, fd, len, 0)")
    local rvB = nil
    local okB = pcall(function()
        rvB = to_num(sc_102(uint64(info_buf), uint64(fd), uint64(INFOBUFSZ), uint64(0)))
    end)
    local nonzeroB = 0
    for off = 0, 0xA0, 8 do
        if to_num(memory.read_qword(info_buf + off)) ~= 0 then nonzeroB = nonzeroB + 1 end
    end
    print("  layoutB: ok=" .. tostring(okB) .. " rv=" .. hexn(rvB or -1) .. " nonzero=" .. nonzeroB)
    if nonzeroB == 0 then
        print("  -> trying layoutC (buf, len): minimal")
        local rvC = nil
        local okC = pcall(function()
            rvC = to_num(sc_102(uint64(info_buf), uint64(0), uint64(fd), uint64(INFOBUFSZ)))
        end)
        local nonzeroC = 0
        for off = 0, 0xA0, 8 do
            if to_num(memory.read_qword(info_buf + off)) ~= 0 then nonzeroC = nonzeroC + 1 end
        end
        print("  layoutC: ok=" .. tostring(okC) .. " rv=" .. hexn(rvC or -1) .. " nonzero=" .. nonzeroC)
    end
end

-- Keep the fd alive for the race in the NEXT run — close it now.
pcall(function() sc_close(fd) end)
print("")
print("=== P829 complete (baseline only; race in p829b) ===")
