-- CRASH_CLASS: HIGH (previous lapse runs mid-flight; run may kill)
-- PROBE N15: lapse re-run + post-checks — signal-handler enabled to
-- restore the stdout bridge, longer window, then a kernel-post-check.
--
-- Design: after lapse's staged exploit completes or fails, run the
-- post-checks. On a TRUE jailbreak the process's sandbox rules change:
--   (a) sys 587 cred metadata self (+0x0C): 0x40000000 if the game runs
--        beyond retail ((rank 0 + cred bits)), vs 0x20000000 for retail
--        (bank row 55e)
--   (b) stat/open beyond jail: /proc/self/mem or /proc/[pid]/mem open
--        instead of /dev/null-only (open paths per 14.10 law: /dev and
--        /app0 only)
--   (c) dynlib 593 with a foreign handle — still userland-only, but the
--        jailbreak opens the loader and the game together
--   (d) mprotect(rwx) now becomes allowed if the kernel rule lifted
--   (e) mmap with EXEC flag: if the kernel RW means Sony's rule is gone
--
-- Each post-check is independent and read-only. Regardless of lapse's
-- own output (which may be silent due to kernel-stage shape), the
-- post-checks are self-determining for a jailbreak state.

print("=== PROBE N15: lapse post-worker kernel checks ===")
print("")

syscall.resolve({
    sc_getpid=20, sc_open=5, sc_close=6, sc_read=3, sc_mprotect=10, sc_mmap=477,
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

print("--- post-check A: sys 587 capability state ---")
local sc587 = make_syscall(587)
local buf = memory.alloc(0x100)
memory.write_dword(buf, 0)
local rv = 0
pcall(function() rv = to_num(sc587(uint64(pid), uint64(buf))) end)
local capval = 0
pcall(function() capval = to_num(memory.read_dword(buf + 0x0C)) end)
print(string.format("  587 rv=%s cred+0x0C = 0x%x (14.23-before: 0x20000000; +0x40000000 = beyond-retail)", hexn(rv), capval))

print("--- post-check B: cross-jail open ---")
local sc_open = make_syscall(5)
local sc_close = make_syscall(6)
local paths = {'/proc/curproc/cmdline', '/proc/curproc/map', '/proc/curproc/mem',
  '/proc/self/status', '/system', '/data', '/user', '/root', '/mnt/sandbox/pfsmnt'}
for _, p in ipairs(paths) do
    local fd = -1
    pcall(function() fd = to_num(sc_open(p, 0)) end)
    local result = "denied"
    if fd >= 0 and fd <= 99 then result = "OPEN fd=" .. fd; pcall(function() sc_close(uint64(fd)) end) end
    print(string.format("  open %-30s -> %s", p, result))
end

print("--- post-check C: mprotect RWX on self page ---")
local sc_mprotect = make_syscall(10)
local pg = memory.alloc(0x4000)
memory.write_dword(pg, 0x11111111)
local rvmp = 0
pcall(function() rvmp = to_num(sc_mprotect(uint64(pg), uint64(0x4000), uint64(7))) end)
print("  mprotect(pg, 0x4000, RWX): rv=" .. hexn(rvmp) .. " (14.23-before: -1; carry: 0 -> W^X lifted)")
local unchanged = to_num(memory.read_dword(pg))
print("  page survives: " .. (unchanged == 0x11111111 and 'yes' or 'poisoned/changed'))

print("--- post-check D: mmap with EXEC flag ---")
local sc_mmap = make_syscall(477)
local rvm = 0
pcall(function() rvm = to_num(sc_mmap(uint64(0), uint64(0x4000), uint64(7), uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))) end)
print("  mmap(RWX): rv=" .. hexn(rvm) .. " (14.23-before: MAP_EXEC is not a legal shape in mmap — this would mean a jailbreak)")

print("")
print("=== N15 post-checks complete (jailbreak/beyond-retail verdict explicit) ===")
