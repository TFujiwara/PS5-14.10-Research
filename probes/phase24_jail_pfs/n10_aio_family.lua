-- CRASH_CLASS: MODERATE
-- PROBE N10: 14.23 AIO batch family — shape-complete discrimination
--
-- The 14.10 law set for AIO family (rows 352a-352k, 65d-65l, 65d-75e):
--   669 multi_submit(cmd=1 read, count 1..32, class 1..3, ids) — stride
--        0x28 per req; "reads bytes moved" result word
--   664 multi_poll(ids, N, states) — states written per id
--   662 multi_delete(ids, N, states)
--   666 multi_cancel(ids, N)
--   670 init — ret 0
--   "count not clamped to buffer" law of 669 in 14.10; "state word per
--    id" written by 664; "unknown id answer 0x80020003 per id" for
--    forged/deleted ids.
--
-- On 14.23, N3b ran only the zero-shapes; this test drives the batch
-- family through the SAME states the 14.10 bank characterized with
-- self-made ids (safe: ids 2..5 in the table, documented unknown-id
-- semantics in 14.10). Everything is kill-safe per 14.10 rows.

print("=== PROBE N10: 14.23 AIO batch family shapes ===")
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

local sc = {}
for _, n in ipairs({670, 669, 662, 664, 666, 661}) do sc[n] = make_syscall(n) end
local ids = memory.alloc(128)
local states = memory.alloc(128)
local reqs = memory.alloc(0x28 * 4)
for i = 0x28 * 4 - 8, 0, -8 do memory.write_dword(reqs + i, 0) end

print("--- 670 init ---")
local rv670 = 0
pcall(function() rv670 = to_num(sc[670](uint64(0), uint64(0))) end)
print("  rv=" .. hexn(rv670) .. " (14.10: 0)")

-- 669 with REAL shapes: cmd=1 (read), class=1
-- reqs[i].0x28: opcode? u32 cmd_word with fields; fill minimal: fd=0...
print("--- 669 multi_submit (cmd=1, class=1, n=2, ids buffer) ---")
memory.write_dword(ids, 2); memory.write_dword(ids + 4, 3)
-- aiocb-shaped reqs (bank 65d: stride 0x28 per req, fd at +0, offset +8,
-- ...)
for i = 0, 1 do
    local base = reqs + i * 0x28
    memory.write_dword(base, 0x14)      -- approx: opcode field filler
    memory.write_dword(base + 4, 0)
    memory.write_qword(base + 8, 0)     -- offset 0
    memory.write_dword(base + 0x10, 0)  -- addr (null)
    memory.write_dword(base + 0x18, 0)  -- nbytes 0
end
local rv669 = 0
pcall(function() rv669 = to_num(sc[669](uint64(1), uint64(reqs), uint64(2), uint64(1), uint64(ids))) end)
print("  rv=" .. hexn(rv669) .. " (14.10: 0 or count-bytes-moved)")
local id2 = to_num(memory.read_dword(ids))
local id3 = to_num(memory.read_dword(ids + 4))
print("  ids after submit: " .. id2 .. ", " .. id3)
local st2 = to_num(memory.read_dword(states))
local st3 = to_num(memory.read_dword(states + 4))
print("  states after submit: " .. hexn(st2) .. ", " .. hexn(st3) .. " (0x80020003=unknown-id on 14.10)")

print("--- 664 poll(N=2) ---")
local rv664 = 0
pcall(function() rv664 = to_num(sc[664](uint64(ids), uint64(2), uint64(states))) end)
print("  rv=" .. hexn(rv664))
st2 = to_num(memory.read_dword(states))
st3 = to_num(memory.read_dword(states + 4))
print("  states: " .. hexn(st2) .. ", " .. hexn(st3))

print("--- 662 delete(N=2) then re-delete, discriminator ---")
local rv662a, rv662b = 0, 0
pcall(function() rv662a = to_num(sc[662](uint64(ids), uint64(2), uint64(states))) end)
st2 = to_num(memory.read_dword(states))
st3 = to_num(memory.read_dword(states + 4))
print("  first delete rv=" .. hexn(rv662a) .. " states=" .. hexn(st2) .. "," .. hexn(st3) .. " (14.10: per-id status)")
pcall(function() rv662b = to_num(sc[662](uint64(ids), uint64(2), uint64(states))) end)
print("  RE-delete  rv=" .. hexn(rv662b) .. " (14.10: -1 second release)")
st2 = to_num(memory.read_dword(states))
print("  states after 2nd: " .. hexn(st2))

print("--- 666 cancel ---")
local rv666 = 0
pcall(function() rv666 = to_num(sc[666](uint64(ids), uint64(2))) end)
print("  rv=" .. hexn(rv666) .. " (14.10 law: -1 on no real reqs)")

print("")
print("=== N10 complete (batch discrimination shapes) ===")
