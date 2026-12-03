-- CRASH_CLASS: MODERATE
-- PROBE p829d2: 519/520 retry with the corrected pointer encoding
--
-- prior art: p829d died mid-call on 517 (row V) — the pointer arg
-- likely got wrapped wrong. This retry:
--   1. uses uint64() objects for ALL pointer args
--   2. skips 517 (the one that died) — the 517 pointer arg length is
--      unknown, and the audit shows 517 (narg=1) takes u_int* → likely
--      the loader's native_invoke handles single-ptr syscalls fine
--      when the pointer arg is uint64-encoded properly,
--   3. runs 519/520 (pdgetpid + pdkill self) FIRST — they are more
--      valuable (they touch process-table state) — then 517 last.

print("=== PROBE p829d2: pd/capsicum with uint64-encoded ptrs ===")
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
local sc_516 = make_syscall(516)
local sc_517 = make_syscall(517)
local sc_519 = make_syscall(519)
local sc_520 = make_syscall(520)

local mypid = to_num(sc_getpid)
print("pid = " .. tostring(mypid))

-- A: 520 pdgetpid (fd, u64* pid)
print("")
print("--- A. sys 520 pdgetpid (via an open fd) ---")
local zfd = -1
pcall(function() zfd = to_num(syscall.open(uint64(mkpath("/dev/zero")), 0)) end)
if zfd < 0 or zfd > 100 then
    -- fallback: dup an existing fd (stdin=0, stdout=1, stderr=2)
    print("  open failed; trying a known-open fd (stdin=0)")
    zfd = 0
end
print("  probe fd = " .. tostring(zfd))
if zfd >= 0 and zfd <= 100 then
    local pidbuf = memory.alloc(8)
    memory.write_qword(pidbuf, 0)
    local rv, got = nil, 0
    local ok = pcall(function()
        rv = to_num(sc_520(uint64(zfd), uint64(pidbuf)))
        got = to_num(memory.read_qword(pidbuf))
    end)
    print(string.format("  pdgetpid: ok=%s rv=%s pid_out=%s",
        tostring(ok), hexn(rv or -1), tostring(got)))
    if got ~= 0 then
        print("  *** non-zero pid derived from fd ***")
    end
end

-- helper: write a C string into a kernel-targeting buffer
function mkpath(s)
    local b = memory.alloc(#s + 2)
    for i = 1, #s do memory.write_byte(b + (i-1), string.byte(s, i)) end
    memory.write_byte(b + #s, 0)
    return b
end

-- B: 519 pdkill (self, sig=0)
print("")
print("--- B. sys 519 pdkill(self, 0) existence check ---")
local rv519 = nil
local ok519 = pcall(function()
    rv519 = to_num(sc_519(uint64(mypid), uint64(0)))
end)
print(string.format("  pdkill(self,0): ok=%s rv=%s", tostring(ok519), hexn(rv519 or -1)))

-- C: 517 cap_getmode (u_int* mode) — retry with clean uint64 pointer
print("")
print("--- C. sys 517 cap_getmode (u_int*) ---")
local modebuf = memory.alloc(4)
memory.write_dword(modebuf, 0xFFFFFFFF)
local rv517, mode517 = nil, -1
local ok517 = pcall(function()
    rv517 = to_num(sc_517(uint64(modebuf)))
    mode517 = to_num(memory.read_dword(modebuf))
end)
print(string.format("  cap_getmode: ok=%s rv=%s mode=%s",
    tostring(ok517), hexn(rv517 or -1), tostring(mode517)))

-- D: netgetsockinfo sanity post-churn (the net family still alive?)
print("")
print("--- D. netgetsockinfo(102) alive check ---")
local sc_102 = make_syscall(102)
local http = -1
pcall(function() http = to_num(syscall.open(uint64(mkpath("/dev/zero")), 0)) end)
if http >= 0 and http <= 100 then
    local ib = memory.alloc(0x1000)
    local rv102 = nil
    pcall(function() rv102 = to_num(sc_102(uint64(http), uint64(ib), uint64(0x1000), uint64(0))) end)
    local nonzero = 0
    for off = 0, 0xA0, 8 do
        if to_num(memory.read_qword(ib + off)) ~= 0 then nonzero = nonzero + 1 end
    end
    print(string.format("  102(fd) post-churn: rv=%s nonzero=%d",
        hexn(rv102 or -1), nonzero))
    pcall(function() syscall.close(uint64(http)) end)
end

print("")
print("=== p829d2 complete ===")
