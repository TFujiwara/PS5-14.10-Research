-- CRASH_CLASS: LOW
-- PROBE N18: evf family signature + flag-mask discrimination (14.23)
--
-- Background (kernel_1422.elf static read, tools/kernel_1422_thunk_resolve.py):
--   evf_create handler @ 0xffffffff80ddaee0 has, early in its prologue:
--       mov r14d,[rsi+8]          ; uap->flags (arg2)
--       test r14d,0xfffffecc      ; flags & ~0x133 must be ZERO
--   => the 14.2x kernel's legal evf-flags mask is 0x133
--      (bits 0x1, 0x2, 0x10, 0x20, 0x100).
--   lapse.lua calls evf_create(name, 0, flags) with flags = 0xf00|j<<16
--   for the confusion step — arg order (name, 0, flags) puts flags in
--   arg3, so create may pass — but lapse's ENLARGE step calls
--   set_evf_flags(evf, 0xff00) => evf_set(id, 0xff00), and 0xff00 has
--   bits 8-11 set which are OUTSIDE the 0x133 mask.
--   If evf_set validates the same mask, the lapse leak technique is
--   structurally dead on 14.2x regardless of offset moves.
--
-- N17's evf_create -1 was SELF-INFLICTED (probe passed (name, flags, 0),
-- permuted; handler read 0xf00 at [rsi+8] and EINVAL'd).
--
-- This probe on-device:
--   A. evf_create with lapse's EXACT arg order (name, 0, flags), flags
--      = legal-mask subset bits, bit by bit and combined.
--   B. evf_create with lapse's confusion flags 0xf00|1<<16 (arg3) —
--      does create validate arg3 too?
--   C. on a created id: evf_set(id, 0xff00) — THE ENLARGE PRIMITIVE.
--      returns 0 => leak technique alive; -1 => structurally dead.
--   D. evf_set(id, legal flags) — control: set must succeed on id.
--   E. evf_delete each id created (no kernel litter).
--
-- Every step pcall-wrapped. No AIO, no sockets96, no grooming — this
-- is a pure signature/device-state read.

print("=== PROBE N18: evf signature + flag-mask (14.23) ===")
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

local sc_evf_create = make_syscall(538)
local sc_evf_set    = make_syscall(544)
local sc_evf_delete = make_syscall(539)

-- name buffer with a REAL C-string (N17 used an empty string — a second
-- confound removed here)
local namebuf = memory.alloc(0x28)
local function set_name(s)
    for i = 1, #s do memory.write_byte(namebuf + (i-1), string.byte(s, i)) end
    memory.write_byte(namebuf + #s, 0)
end

print("--- A: evf_create(name, 0, flags) — lapse arg order, legal bits ---")
local FLAG_BITS = {0x1, 0x2, 0x10, 0x20, 0x100, 0x133, 0x0}
local alive_ids = {}
for _, f in ipairs(FLAG_BITS) do
    set_name("N18c" .. string.format("%x", f))
    local id = nil
    local ok = pcall(function()
        id = to_num(sc_evf_create(uint64(namebuf), uint64(f), uint64(0)))
    end)
    local verdict
    if ok and id >= 0 and id < 1024 then
        verdict = "ALIVE"
        table.insert(alive_ids, id)
    else
        verdict = "fail rv=" .. hexn(id or -1)
    end
    print(string.format("  flags=0x%-5x create %s", f, verdict))
end

print("")
print("--- B: evf_create(name, 0, confusion flags) — arg3 validation ---")
local CONF_FLAGS = {0xf00, 0xff00, 0x1ff00, 0x13300}
for _, f in ipairs(CONF_FLAGS) do
    set_name("N18b" .. string.format("%x", f))
    local id = nil
    local ok = pcall(function()
        id = to_num(sc_evf_create(uint64(namebuf), uint64(0), uint64(f)))
    end)
    local verdict
    if ok and id >= 0 and id < 1024 then
        verdict = "ALIVE (arg3 NOT masked!) id=" .. id
        table.insert(alive_ids, id)
    else
        verdict = "fail rv=" .. hexn(id or -1)
    end
    print(string.format("  flags=0x%-6x create %s", f, verdict))
end

print("")
print("--- D/C: evf_set(id, flags) on the first alive id ---")
local probe_id = alive_ids[1]
if probe_id then
    print(string.format("  using id=%s", probe_id))
    -- D: legal control
    local rvD = nil
    pcall(function() rvD = to_num(sc_evf_set(uint64(probe_id), uint64(0x133))) end)
    print(string.format("  set(id, 0x133)  rv=%s (expect 0)", hexn(rvD or -1)))
    -- C: THE ENLARGE PRIMITIVE
    local rvC = nil
    pcall(function() rvC = to_num(sc_evf_set(uint64(probe_id), uint64(0xff00))) end)
    print(string.format("  set(id, 0xff00) rv=%s", hexn(rvC or -1)))
    print("  (rv=0 => lapse ENLARGE alive; rv=-1 => mask enforced, leak structurally dead)")
else
    print("  no alive id from A/B — set tests skipped")
end

print("")
print("--- E: delete all created ids ---")
for _, id in ipairs(alive_ids) do
    local rvd = nil
    pcall(function() rvd = to_num(sc_evf_delete(uint64(id))) end)
    print(string.format("  delete(%s) rv=%s", id, hexn(rvd or -1)))
end

print("")
print("=== N18 complete ===")
