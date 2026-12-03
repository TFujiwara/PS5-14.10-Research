-- CRASH_CLASS: MODERATE
-- PROBE p829d:  sys_pdkill / sys_pdgetpid (519/520) — ungated process-space
-- syscalls per the CUSTOM_SYSCALL_AUDIT (both narg 2, UNGATED list).
--
-- The UNGATED list shows them as "userland-reachable from any process".
-- If pdkill is a NO-CELL for the game process, we can kill other system
-- services (identity confusion probe) — or kill the daemon sandbox, and
-- the process-state matrix (pdkill signature) has the holes the audit
-- flagged.
--
-- Also: 517 cap_getmode, 516 cap_enter — cap-mode syscalls from the
-- FreeBSD capsicum family, all UNGATED per the audit; they can flip
-- the process into capabilities mode (irreversible!), worth measuring
-- what state the game process is already in.
--
-- All calls read-only or self-targeted here (no kills of other pids).

print("=== PROBE P829d: 519/520 pd * + 516/517 capsicum-state ===")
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
local sc_516 = make_syscall(516)   -- sys_cap_enter
local sc_517 = make_syscall(517)   -- sys_cap_getmode
local sc_519 = make_syscall(519)   -- sys_pdkill
local sc_520 = make_syscall(520)   -- sys_pdgetpid

print("pid = " .. to_num(sc_getpid))

-- 517 cap_getmode: (u_int *mode) — returns whether the process is in
-- capabilities mode. arg = pointer to a 4-byte int.
print("")
print("--- A. sys 517 cap_getmode (self) ---")
local modebuf = memory.alloc(4)
memory.write_dword(modebuf, 0xFFFFFFFF)
local rv517, mode517 = nil, nil
local ok517 = pcall(function()
    rv517 = to_num(sc_517(uint64(modebuf)))
    mode517 = to_num(memory.read_dword(modebuf))
end)
print(string.format("  ok=%s rv=%s mode=%s", tostring(ok517), hexn(rv517 or -1), tostring(mode517)))

-- 516 cap_enter: UNDOABLE — enters capsicum mode (restricts the process).
-- We DO NOT CALL IT (irreversible), just note its existence.
print("  (516 cap_enter: NOT CALLED — irreversible capsicum mode)")

-- 520 pdgetpid: (fd, u64 *pid) — resolves the procctl-relevant pid of
-- a file descriptor. If it works on an arbitrary fd, we can resolve
-- other processes. Self-test with our own pid via a /dev/zero fd.
print("")
print("--- B. sys 520 pdgetpid (self via /dev/zero fd) ---")
local zb = memory.alloc(0x20)
local zpath = "/dev/zero"
for zi = 1, #zpath do memory.write_byte(zb + (zi-1), string.byte(zpath, zi)) end
memory.write_byte(zb + #zpath, 0)
local zfd = -1
pcall(function() zfd = to_num(syscall.open(zb, 0)) end)
print("  /dev/zero fd = " .. tostring(zfd))
if zfd >= 0 and zfd <= 100 then
    local pidbuf = memory.alloc(8)
    memory.write_qword(pidbuf, 0)
    local rv520 = nil
    local ok520 = pcall(function() rv520 = to_num(sc_520(uint64(zfd), uint64(pidbuf))) end)
    local got_pid = to_num(memory.read_qword(pidbuf))
    print(string.format("  pdgetpid(fd): ok=%s rv=%s pid_out=%s",
        tostring(ok520), hexn(rv520 or -1), tostring(got_pid)))
    pcall(function() syscall.close(zfd) end)
end

-- 519 pdkill: (pid, sig) — SELF-test only (kill own pid with sig 0 =
-- existence check). NO other pid is targeted in this probe.
print("")
print("--- C. sys 519 pdkill (self, sig=0 existence check) ---")
local mypid = to_num(sc_getpid)
local rv519 = nil
local ok519 = pcall(function() rv519 = to_num(sc_519(uint64(mypid), uint64(0))) end)
print(string.format("  pdkill(self, 0): ok=%s rv=%s (0 = self-signaling allowed)",
    tostring(ok519), hexn(rv519 or -1)))

print("")
print("=== P829d complete ===")
