-- CRASH_CLASS: LOW
-- PROBE N6: 14.23 threading/UMTX battery (loader vehicle)
--
-- The 14.10 laws to verify: umtx op 5 = correct WAIT blocking, op 21 =
-- NWAKE_PRIVATE returns 0, op MUTEX_LOCK=13 writes owner TID (rows
-- 56i2/152k); thr budget ~25/11/9 per loader process (rows 242a/244a/
-- 245a); C11 threading + atomic; thread budget sanity.
-- All kill-safe shapes: no real thread spawn from corrupted contexts,
-- standard shapes only that the bank proved alive on 14.10.

print("=== PROBE N6: 14.23 threading/umtx battery ===")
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
print("  pid = " .. pid)
print("")

-- UMTX syscall = 454, ops per the bank: UMTX_OP_WAIT=5? Actually per the
-- bank: op 5 = WAIT equation (row 56i2: ops 5/21 ret=0, op 5 wrote TID-
-- shaped owner word). UMTX_OP_NWAKE_PRIVATE = 21. The op numbers from
-- the 14.10 doc: umutex ops are: LOCK=13? The row reads: 'op 5 wrote a
-- TID-shaped owner word'. Reproduce EXACT shapes from the row:
-- sc 454 op5: uaddr=page, val/owner word written.
print("--- A: UMTX(454) op battery ---")
local sc_umtx = make_syscall(454)
local page = memory.alloc(4096)
memory.write_dword(page, 0)

-- op 5 (WAIT shape from the bank): uaddr1=page, uaddr2=valptr? per
-- FreeBSD umtx: op 5 = UMTX_OP_WAIT with (val, uaddr2). Simplest bank
-- shape: (_umtx_op(uaddr=page, op=5, val=0, uaddr2=0, uaddr=...))
local rv5 = 0
pcall(function() rv5 = to_num(sc_umtx(uint64(page), uint64(5), uint64(0), uint64(0), uint64(0))) end)
print("  op5 WAIT(zeros): rv=" .. hexn(rv5) .. " (14.10 law: blocks-on-value-match)")
-- after the (instant-timeout?) shape, read back the owner word the bank
-- says op5 writes:
local w0 = to_num(memory.read_dword(page))
print("    page word after op5: " .. hexn(w0) .. " (bank: TID-shaped owner)")

-- op 21 (NWAKE_PRIVATE, from row 152k)
local rv21 = 0
pcall(function() rv21 = to_num(sc_umtx(uint64(page), uint64(21), uint64(1), uint64(0), uint64(0))) end)
print("  op21 NWAKE_PRIVATE: rv=" .. hexn(rv21) .. " (14.10 law: returns 0)")

-- op 6 (trylock, from row 385a: 'UMTX trylock(op 6) always -1 from child')
local rv6 = 0
pcall(function() rv6 = to_num(sc_umtx(uint64(page), uint64(6), uint64(0), uint64(0), uint64(0))) end)
print("  op6 trylock: rv=" .. hexn(rv6) .. " (14.10: typically -1 parent)")

print("")
print("--- B: thread budget probe (thr_new count) ---")
-- the 14.10 law: ~25/11/9 per loader process (rows 242a/244a/245a).
-- SAFE probe: create child threads with start_func = a RET gadget? That
-- needs .text gadget... untenable on 14.23 XOM. Instead: measure only
-- how many thr_new spawns ACCEPT the (NULL,0x38) param (entry-refused=
-- 0 spawns - we know from N4 that the NULL shape is -1: budget test is
-- via the C11 Thrd_create family? The loader exposes its own C runtime
-- coroutine - spawn via Lua is NOT available in 14.23 loader without
-- cross-call).
-- So B on 14.23 measures only the SYS-side accounting by spawning a
-- thread with an address already known to be a plain syscall-RET-like
-- stub inside the LOADER's own data?? NOT AVAILABLE without gadgets.
-- Honest skip: B measures only the thr_new entry-laws (N4 done). Skip.
print("  (B skipped on 14.23 via this vehicle: needs in-process gadget)")
print("")

print("--- C: mmap/GPU-shape symmetric check (mmap and munmap a page) ---")
local sc_mmap = make_syscall(477)
local sc_munmap = make_syscall(73)
local page2 = 0
pcall(function() page2 = to_num(sc_mmap(uint64(0), uint64(0x4000), uint64(0x33), uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))) end)
print("  mmap GPU-shape: rv=" .. hexn(page2))
if page2 > 0 and page2 < 0x800000000000 then
    local rvu = 0
    pcall(function() rvu = to_num(sc_munmap(uint64(page2), uint64(0x4000))) end)
    print("  munmap: rv=" .. hexn(rvu) .. " (expect 0)")
    -- re-mmap to verify the freed range reusability (14.10 law 346b: pool)
    local page3 = 0
    pcall(function() page3 = to_num(sc_mmap(uint64(0), uint64(0x4000), uint64(0x33), uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))) end)
    print("  re-mmap after munmap: rv=" .. hexn(page3) .. " (reuse check)")
end
print("")
print("=== N6 complete (umtx laws + mmap reuse; thread budget skipped) ===")
