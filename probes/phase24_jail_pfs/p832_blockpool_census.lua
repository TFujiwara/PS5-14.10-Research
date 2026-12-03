-- CRASH_CLASS: MODERATE
-- PROBE p832: sys_blockpool_batch (657) device shape + op sweep
--
-- prior art:
--   SYSCALLS/HUNT_MATRIX.md: 657 narg=4, UNGATED, per-op handlers
--     0x805bb9ad-0x805bbaa10 range (5 ops per P3)
--   SYSCALLS/P3_FINDINGS.md §5: "copyin under the container mutex at
--     four sites; msleep_sbt bounce-buffer under the same lock; count
--     is only sign-checked; quadratic op-2/op-4 chains cost n(n+1)/2
--     in-lock copyins" — i.e. DoS class only, not corruption
--   CLAUDE.md: blockpool_batch(657) "returns status dword 0 only;
--     still writes after close(h) but the write is worthless."
--
-- What nobody measured: the OP SEMANTICS with REAL batch payloads —
-- the 5 ops (0xB..0xF?) and what the per-op record layout is. Without
-- knowing op semantics, no corruption-flavored shape can be tested.
-- This probe identifies: (1) which ops answer, (2) what bytes each op
-- writes back, (3) the record stride.

print("=== PROBE P832: 657 blockpool_batch op census ===")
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
local sc_653 = make_syscall(653)   -- blockpool_open narg=1
local sc_654 = make_syscall(654)   -- blockpool_map   narg=5
local sc_655 = make_syscall(655)   -- blockpool_unmap narg=3
local sc_657 = make_syscall(657)   -- blockpool_batch narg=4

print("pid = " .. to_num(sc_getpid))

-- First: open a blockpool handle. narg=1: unknown arg order.
-- The CLAUDE.md row says "blockpool_batch(657) returns status 0 only;
-- still writes after close(h)" — an open-based test needs a handle.
print("")
print("--- A. blockpool_open(653) with several shapes ---")
local handle = -1
local sizes = { 0x10000, 0x100000, 0x400000 }
for si, sz in ipairs(sizes) do
    buf = memory.alloc(sz)
    for rh, rv in ipairs({0, 1, 2, 3}) do
        local rv2 = nil
        local ok = pcall(function() rv2 = to_num(sc_653(uint64(sz))) end)
        if ok and rv2 and rv2 > 0 and rv2 < 1000 then
            -- pool handle could be an fd-like number
            if handle == -1 then handle = rv2 end
            print("  open(" .. string.format("0x%x", sz) .. "): rv=" .. rv2)
        else
            print("  open(" .. string.format("0x%x", sz) .. "): rv=" .. hexn(rv2 or -1))
        end
    end
    break
end
print("  handle = " .. tostring(handle))

-- B: enumerate batch operations — the P3 doc says per-op handlers in
-- 0x805bb9ad..0x805bbaa10 range, stride ~0x100 each — likely 6-8 ops.
-- shape: 657(handle, records, count, ???)
print("")
print("--- B. 657 with zero-count and dummy records ---")
local recs = memory.alloc(0x400)
for off = 0, 0x400 - 8, 8 do memory.write_qword(recs + off, 0) end
for op_test = 0, 8 do
    memory.write_qword(recs, op_test)          -- op marker in record[0]
    local status = memory.alloc(4)
    memory.write_dword(status, -1)
    local rv = nil
    local ok = pcall(function()
        rv = to_num(sc_657(uint64(handle >= 0 and handle or 0), uint64(recs), uint64(1), uint64(status)))
    end)
    local st = to_num(memory.read_dword(status))
    print(string.format("  op=%d: ok=%s rv=%s status_out=%s",
        op_test, tostring(ok), hexn(rv or -1), hexn(st)))
end

print("")
print("=== P832 complete ===")
