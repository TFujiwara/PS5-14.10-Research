-- CRASH_CLASS: LOW
-- PROBE N16: 14.23 kernel-REACHABILITY differential battery — the LAST
-- userland-visible reading surfaces the bank never fully swept, all
-- kill-safe shapes from the 14.10 laws.
--
-- 14.10 reference laws (all CARRIED per our N-series or preceded):
--   547 qmp: owned=0, zeros/kernel=-1 (N3c/N6 carried)
--   674 vm-map: GATED on 14.23 (N2/N5)
--   632 thr_get_ucontext: dead (14.10: PR #71)
--   615 stats family: algebra of self-stat via first output pointer
--     (docs/SYS_611_613_615_STATS_FAMILY_13_60.md: "credential-free
--     self-stat")
--   572 VM info query: -1 for (addr,out,size); 0-but-empty for
--     (out,cmd,size) 14.10/measured 54i
--   sys 612: -1 for member values 0..8 (14.10: 54k read)
--   sys 620 zero-args: 0 (14.10: 46a)
--   sys 608: GATED on 14.23 (N3b)
--
-- The kernel-REACHABILITY question the user asked is: is there ANY
-- userland-visible byte that comes from kernel pages on 14.23? The bank
-- never saw one on 14.10 (docs: "no kernel pointers found everywhere",
-- supervisor bit enforced). Test the few remaning live shapes on 14.23
-- (615 self-stat, 572 VM info, 612 edges, plus the 601 command set with
-- OUR pid — the 601 was gated in N3b, so its 14.10 law may only carry
-- for cmd 0x00 with self pid — try exactly that).
--
-- ALSO: 624 VM-op counter — the bank's madvise oracle side channel; on
-- 14.10 it counted +5/mmap with zero jitter. 14.23? Run it (mmap and
-- count; gated if 14.23 hardened the madvise discriminator).

print("=== PROBE N16: kernel-reachability last-mile (userland bytes) ===")
print("")

syscall.resolve({
    sc_getpid=20, sc_open=5, sc_close=6, sc_read=3, sc_mmap=477,
    sc_madvise=75,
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

print("--- A: 615 family (credential-free self-stat) ---")
local sc615 = make_syscall(615)
local a = memory.alloc(8)
local b = memory.alloc(8)
local rv = 0
pcall(function() rv = to_num(sc615(uint64(0), uint64(a), uint64(b))) end)
local v1 = 0; local v2 = 0
pcall(function() v1 = to_num(memory.read_dword(a)) end)
pcall(function() v2 = to_num(memory.read_dword(b)) end)
print(string.format("  615(0,a,b) rv=%s a=%s b=%s (14.10 law: class-0 resident count in a)", hexn(rv), hexn(v1), hexn(v2)))
local rv2 = 0
pcall(function() rv2 = to_num(sc615(uint64(pid), uint64(a), uint64(b))) end)
print("  615(self-pid) rv=" .. hexn(rv2) .. " (self-path law)")

print("--- B: 572 VM info (14.10: 0-but-empty shape) ---")
local sc572 = make_syscall(572)
local ob = memory.alloc(0x100)
for i = 0, 0xFF, 4 do memory.write_dword(ob + i, 0x5A5A0000 + i) end
local rb572 = 0
pcall(function() rb572 = to_num(sc572(uint64(ob), uint64(0), uint64(0x100))) end)
local touched = 0
for i = 0, 0xFF, 4 do
    local v = to_num(memory.read_dword(ob + i))
    if v ~= (0x5A5A0000 + i) then touched = touched + 1 end
end
print(string.format("  572(out,cmd,size) rv=%s touched=%d/64 (14.10: 0-but-empty)", hexn(rb572), touched))
local rb572b = 0
pcall(function() rb572b = to_num(sc572(uint64(0), uint64(ob), uint64(0x100))) end)
print("  572(cmd shape): rv=" .. hexn(rb572b))

print("--- C: 612 edges + 620 ---")
local sc612 = make_syscall(612)
for _, m in ipairs({0, 1, 8, 9}) do
    local r = 0
    pcall(function() r = to_num(sc612(uint64(m))) end)
    print(string.format("  612(%d) rv=%s (14.10 law: -1 for 0..8)", m, hexn(r)))
end
local sc620 = make_syscall(620)
local r620 = 0
pcall(function() r620 = to_num(sc620(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0))) end)
print("  620 zeros rv=" .. hexn(r620) .. " (14.10 law: 0)")

print("--- D: 624 VM-op counter via madvise (the 14.10 side channel) ---")
local sc624 = make_syscall(624)
local sc_madvise = make_syscall(75)
local p1 = 0
pcall(function() p1 = to_num(sc_mmap(uint64(0), uint64(0x4000), uint64(3), uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))) end)
local c1, c2 = 0, 0
pcall(function() c1 = to_num(sc624()) end)
pcall(function() sc_madvise(uint64(p1), uint64(0x4000), uint64(3)) end)  -- MADV_DONTNEED-ish
pcall(function() c2 = to_num(sc624()) end)
print(string.format("  624 counter: c1=%s c2=%s delta=%s (14.10 law: +5/mmap, zero jitter)", hexn(c1), hexn(c2), hexn(to_num(c2) - to_num(c1))))

print("")
print("=== N16 complete (last-mile kernel-reachability) ===")
