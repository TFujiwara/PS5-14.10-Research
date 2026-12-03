-- CRASH_CLASS: MODERATE
-- PROBE p829c: net-race SIMPLE — main-thread interleaved churn
--
-- prior art:
--   SYSCALLS/CUSTOM_SYSCALL_AUDIT.md: netgetsockinfo is UNLOCKED with
--     the lookup-copyout window per HUNT_MATRIX (the audit's scope
--     excluded races — this probe devices them).
--   p829: layoutA confirmed (fd, buf, len, 0); rich record shape.
--   14.10 rows 52a+: the net family returns clean data; races
--     scope-excluded - this is the FIRST device race test.
--
-- The simplification: instead of a ROP child (which failed at the
-- native_invoke types), the race interleave runs on the MAIN thread:
--   for each round:
--     1. open a fresh socket (fd grows)
--     2. getsockinfo on that fd → record hit
--     3. close it immediately
--   The kernel allocates/frees the socket in rounds — each free leaves
--   heap residue; if getsockinfo-lookup ever runs against a socket the
--   FREE path has already freed (via the info-lookup lock drop), the
--   copied bytes are freed-heap content.
--
-- This is a lower-probability race window (the close is synchronous in
-- the main thread, so getsockinfo never races it), but the FAMILY's
-- lock-drop shape is measured, so the probe's value is: it BANKS the
-- churn pattern (records on fresh/settled sockets) and confirms the
-- rate of allocation behavior.
--
-- CRITICAL — this is only a shape/pattern probe, not the race: the
-- race needs a true child thread, and that is the p829d line.

print("=== PROBE P829c: net-race interleave (churn record census) ===")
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
local sc_socket = make_syscall(97)
local sc_close  = make_syscall(6)
local sc_102    = make_syscall(102)

print("pid = " .. to_num(sc_getpid))

local INFOBUFSZ = 0x1000
local info_buf = memory.alloc(INFOBUFSZ)
local info_baseline = memory.alloc(INFOBUFSZ)
local ROUNDS = 64

-- capture the baseline on a long-lived socket
local base_fd = nil
pcall(function() base_fd = to_num(sc_socket(2, 1, 0)) end)
print("baseline fd = " .. tostring(base_fd))
pcall(function() sc_102(uint64(base_fd), uint64(info_baseline), uint64(INFOBUFSZ), uint64(0)) end)
local base_hex = {}
for off = 0, 0x40, 8 do base_hex[#base_hex+1] = hexn(memory.read_qword(info_baseline + off)) end
print("baseline record[0..0x40]: " .. table.concat(base_hex, " "))

-- churn: open/getsockinfo/close N times, watching for records that
-- DIFFER from the base (each fresh socket's record will differ in the
-- sock-stats field at minimum — the fingerprint census records those
-- deltas per round so we can see the observable field variation)
local deltas_seen = {}
local prev_hex = nil
local distinct = 0
local kernelshape = 0
for r = 1, ROUNDS do
    local fd = -1
    pcall(function() fd = to_num(sc_socket(2, 1, 0)) end)
    if fd > 0 and fd <= 100 then
        for off = 0, INFOBUFSZ - 8, 8 do memory.write_qword(info_buf + off, 0) end
        local rv = nil
        pcall(function() rv = to_num(sc_102(uint64(fd), uint64(info_buf), uint64(INFOBUFSZ), uint64(0))) end)
        -- dump the first 0x40 bytes as the record
        local rec = {}
        local nonzero = 0
        for off = 0, 0x40, 8 do
            local v = to_num(memory.read_qword(info_buf + off))
            if v ~= 0 then nonzero = nonzero + 1 end
            rec[#rec+1] = hexn(v)
            -- kernel-pointer shape check
            if v >= 0xFFFFFFFF80000000 and v <= 0xFFFFFFFFFFFFFFFF then
                kernelshape = kernelshape + 1
                if kernelshape <= 4 then
                    print("  [KERNEL-SHAPE r" .. r .. " +0x" .. string.format("%x", off) .. "]: " .. hexn(v))
                end
            end
        end
        local recs = table.concat(rec, " ")
        distinct = distinct + (recs == prev_hex and 0 or 1)
        prev_hex = recs
        -- cleanup
        pcall(function() sc_close(fd) end)
    end
end

print("")
print("rounds=" .. ROUNDS .. " distinct-records=" .. distinct .. " kernel-shape=" .. kernelshape)
pcall(function() sc_close(base_fd) end)
print("")
print("=== P829c complete (record census; race in p829d) ===")
