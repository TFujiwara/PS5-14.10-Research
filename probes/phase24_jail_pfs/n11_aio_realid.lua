-- CRASH_CLASS: MODERATE
-- PROBE N11: 14.23 AIO REAL-ID deep run — submit → poll → read → delete
-- cycle per-id, plus fd-shaped submits (/dev/null fd is closed on 14.23,
-- so fd=-1 from an anon path), plus the real-id REUSE law (435a-LIFO).
--
-- Uses ids REALS from the 669 submit with fd=-1 (invalid-op? banks 14.10
-- row: submit requires real ask, without fd result... let's see the
-- actual behavior). Poll states stand for per-id answer bytes; on 14.23
-- the 16901 was a REAL id per N10 - the deep run asks what happens with
-- delete(id) + re-submit + delete/reuse.

print("=== PROBE N11: AIO real-id deep run ===")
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

local S = {}
for _, n in ipairs({670, 669, 664, 662, 666}) do S[n] = make_syscall(n) end
local ids = memory.alloc(128)
local states = memory.alloc(128)

print("--- pass 1: submit n=1 -> capture the real id ---")
memory.write_dword(ids, 2)
pcall(function() S[670](uint64(0), uint64(0)) end)
local reqs = memory.alloc(0x28)
for i = 0, 0x27, 8 do memory.write_dword(reqs + i, 0) end
local r1 = 0
pcall(function() r1 = to_num(S[669](uint64(1), uint64(reqs), uint64(1), uint64(1), uint64(ids))) end)
local id1 = to_num(memory.read_dword(ids))
print("  submit rv=" .. hexn(r1) .. " id1=" .. id1 .. " (hex " .. hexn(id1) .. ")")

print("--- poll the real id ---")
pcall(function() S[664](uint64(ids), uint64(1), uint64(states)) end)
print("  state[0]=" .. hexn(to_num(memory.read_dword(states))) .. " (real id state)")

print("--- pass 2: submit n=3 (do the ids have generation continuity?) ---")
memory.write_dword(ids, 2); memory.write_dword(ids + 4, 3); memory.write_dword(ids + 8, 4)
local r2 = 0
pcall(function() r2 = to_num(S[669](uint64(1), uint64(reqs), uint64(3), uint64(1), uint64(ids))) end)
local i1 = to_num(memory.read_dword(ids))
local i2 = to_num(memory.read_dword(ids + 4))
local i3 = to_num(memory.read_dword(ids + 8))
print("  submit rv=" .. hexn(r2) .. " ids=" .. i1 .. "," .. i2 .. "," .. i3 ..
  string.format(" (hex %s,%s,%s)", hexn(i1), hexn(i2), hexn(i3)))

print("--- decode the id pattern (435a law: gen<<13|slot) ---")
for _, v in ipairs({i1, i2, i3}) do
    if v > 0 and v < 0x100000 then
        local gen = math.floor(v / 8192)
        local slot = v - gen * 8192
        print(string.format("  id %d (0x%x): gen=%d slot=%d", v, v, gen, slot))
    end
end

print("--- delete pass: delete all three (per-id states) ---")
for i = 0, 15, 4 do memory.write_dword(states + i, 0) end
memory.write_dword(ids, i1); memory.write_dword(ids + 4, i2); memory.write_dword(ids + 8, i3)
local rd = 0
pcall(function() rd = to_num(S[662](uint64(ids), uint64(3), uint64(states))) end)
print("  delete rv=" .. hexn(rd) ..
  " states=" .. hexn(to_num(memory.read_dword(states))) .. "," ..
  hexn(to_num(memory.read_dword(states + 4))) .. "," ..
  hexn(to_num(memory.read_dword(states + 8))))

print("--- reuse test (435a law: exact-LIFO id reuse) ---")
memory.write_dword(ids, 2)
pcall(function() S[669](uint64(1), uint64(reqs), uint64(1), uint64(1), uint64(ids)) end)
local idR = to_num(memory.read_dword(ids))
print("  re-submit id=" .. idR .. " (hex " .. hexn(idR) .. ") — 435a law: LIFO reuse = the last freed id")

print("--- cancel after everything ---")
memory.write_dword(ids, idR)
local rc = 0
pcall(function() rc = to_num(S[666](uint64(ids), uint64(1))) end)
print("  cancel rv=" .. hexn(rc))
print("")
print("=== N11 complete ===")
