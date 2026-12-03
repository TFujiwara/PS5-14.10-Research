-- CRASH_CLASS: MODERATE
-- PROBE p828: sys_dynlib_load_prx reachability + the #592 race shape
--
-- prior art:
--   SYSCALLS/MEMCORRUPT_FINDINGS.md (#592 reload, PLAUSIBLE): the
--     get_list off-by-one race writes 4 bytes past a count*4 buffer
--     IF list_length > count gets created by a racing append; the
--     write site is 0x80554263, value = module handle u32.
--   SYSCALLS/HUNT_MATRIX.md: #594 load_prx = "thin wrapper, 64KB zone
--     alloc, real body via UNK_804655c0 stored in td+0x3a0" — the real
--     body is the loader helper at 0x80d5xxxx region.
--   gate audit: #594 narg=4 UNGATED (userland-reachable from any proc)
--   CLAUDE.md: dynlib_get_info(593) works on the game process (39
--     modules listed) — the dynlib API family is ALIVE from the game jail.
--
-- p828 shape:
--   A. 593 (dynlib_get_info) alive? — the baseline (39 modules the
--      bank measured on 14.10 should re-appear on 14.23; if 593
--      answers, the family is open from the game process).
--   B. 594 (load_prx): try loading a minimal SPRX from a path the
--      jail can read (e.g. /app0/*.sprx or /savedata0/ - a GOOD
--      test: can the game process load a module at all?). If the
--      entitlement gate rejects, -1 is the result and the race
--      candidate is unreachable from this process.
--   C. 592 (get_list): run it TWICE concurrently (thr_new ROP child
--      + main) with a third thread churning load/unload — the
--      race-window detector. But B is the realism gate: no module
--      load = no list mutation = no race to catch.
--
-- All syscalls via make_syscall (number test).

print("=== PROBE P828: dynlib load_prx reachability + 592 race prep ===")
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

local sc_592 = make_syscall(592)
local sc_593 = make_syscall(593)
local sc_594 = make_syscall(594)
local sc_595 = make_syscall(595)
local sc_getpid = make_syscall(20)

print("pid = " .. to_num(sc_getpid()))

-- A. 593: dynlib_get_info on the game process — the family baseline
local info = memory.alloc(0x200)
local rv593 = nil
local ok593 = pcall(function()
    rv593 = to_num(sc_593(uint64(2), uint64(info)))   -- handle 2 per N5 map
end)
print("")
print("--- A. sys 593 get_info(handle=2) ---")
print("  ok=" .. tostring(ok593) .. " rv=" .. hexn(rv593 or -1))
if ok593 and rv593 == 0 then
    local name_at = info + 0x40
    local nm = {}
    for ci = 0, 16 do
        local b = to_num(memory.read_byte(name_at + ci))
        if b == 0 then break end
        nm[#nm+1] = string.char(b)
    end
    print("  name=" .. table.concat(nm, ""))
end

-- B. 594: load_prx — the reachability test. Signature: 594(narg=4):
--    likely (path, out_handle, args, flags) per sys calls like PS4's.
--    Try loading a module from the system /app0 that the game owns.
local svc_paths = {"/system/ex/module/libsceSsl.sprx.ext",
                   "/system/common/lib/libSceSysmodule.sprx",
                   "/app0/sce_module/libSceNgsInternal.sprx"}
print("")
print("--- B. sys 594 load_prx reachability ---")
local loaded_handle = nil
for pi, p in ipairs(svc_paths) do
    local pb = memory.alloc(0x100)
    for ci = 1, #p do memory.write_byte(pb + (ci-1), string.byte(p, ci)) end
    memory.write_byte(pb + #p, 0)
    local out_handle = memory.alloc(4)
    memory.write_dword(out_handle, -1)
    local rv = nil
    local ok = pcall(function()
        rv = to_num(sc_594(uint64(pb), uint64(0), uint64(0), uint64(0)))
    end)
    print(string.format("  [%d] %s : ok=%s rv=%s", pi, p, tostring(ok), hexn(rv or -1)))
    if rv and rv == 0 then loaded_handle = out_handle end
end

-- C. 592: get_list with a small buffer (the module handle carries count
--    semantics) — measure the count and the size-class behavior.
print("")
print("--- C. sys 592 get_list ---")
local cnt_buf = memory.alloc(0x100)
local list_buf = memory.alloc(0x400)
local cntp = memory.alloc(4)
memory.write_dword(cntp, 0x400 / 4)   -- declared capacity 256
local rv592 = nil
pcall(function()
    rv592 = to_num(sc_592(uint64(list_buf), uint64(cntp), uint64(0)))
end)
local actual_cnt = to_num(memory.read_dword(cntp))
print("  rv=" .. hexn(rv592 or -1) .. " count=" .. actual_cnt)
-- the module handle list: first 8 handles
local handles = {}
for hi = 0, math.min(7, actual_cnt - 1) do
    handles[#handles+1] = hexn(memory.read_dword(list_buf + hi*4))
end
print("  first handles: " .. table.concat(handles, " "))

print("")
print("=== P828 complete ===")
