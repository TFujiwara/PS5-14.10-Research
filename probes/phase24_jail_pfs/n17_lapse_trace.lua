-- CRASH_CLASS: MODERATE
-- PROBE N17: lapse-trace 14.23 — the stage-2 diagnostic decomposed
--
-- The lapse kill at 14.23 was located pre-`[+] Leak kernel addresses`
-- (N14 stage-2 kill: stage-1 prints arrived, leak never printed, process
-- died before the leak print, and the console hung on close during the
-- lapse's own cleanup).
--
-- This probe is NOT lapse. It is a DIAGNOSTIC reproduction of the exact
-- steps lapse takes for stage-2 (leak_kernel_addrs) — isolated, each
-- step traced, each pcall wrapped, NO clean-up hang on fail.  The goal
-- is to identify exactly which of the leak_kernel_addrs substeps dies
-- on 14.23 with a clean Lua error rather than a process kill.
--
-- The substeps (from lapse.lua leak_kernel_addrs):
--   1. new_evfs (evf_create handles, NUM_HANDLES=0x100 per attempt, with
--      flags 0xf00|j<<16)          <- 14.23 kernel object type alive?
--   2. get_rthdr(sd, buf, 0x80)   <- read from sd_pair[1]
--      (this is connect+getsockopt pathname — the bank shape)
--   3. check buf flags == 0xf00   <- whether the confused evf-rthdr
--      overlap happened (the leak)
--   4. free one of rthdr (close sd_pair[2]) reclaim with evf
--   5. set_evf_flags(evf, expected_flag)
--   6. verify buf = expected_flag  <- the leak succeeded
--   7. read kernel_addr at buf+0x28  (the "evf cv" string addr)
--   8. read kbuf_addr at buf+0x40
--
-- Probe measures each step's return.
-- The 14.10 shapes come from the lapse.lua source (n0llptr), which
-- targets PS5 <= 10.01. All shapes assumed carried or not.

print("=== PROBE N17: lapse stage-2 trace ===")
print("")

syscall.resolve({
    sc_getpid = 20, sc_open = 5, sc_close = 6, sc_read = 3,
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
local sc_getpid = make_syscall(20)
print("pid=" .. to_num(sc_getpid()))
print("")

-- LAPSE SHAPES (from lapse.lua):
-- evf_create = sys 0x21a = 538  (style: syscall.evf_create(name, flags...))
-- evf_set    = sys 0x220 = 544
-- evf_clear  = sys 0x221 = 545
-- evf_delete = sys 0x21b = 539
-- socketpair = sys 0x87 = 135
-- getsockopt = sys 0x76 = 118
-- setsockopt = sys 0x69 = 105
-- close      = sys 6
-- ip6_rthdr  = getsockopt(SOL_IPV6=41, IPV6_RTHDR=36) on AF_INET6 socket

local sc_evf_create = make_syscall(538)
local sc_evf_set = make_syscall(544)
local sc_evf_delete = make_syscall(539)
local sc_socketpair = make_syscall(135)
local sc_socket = make_syscall(97)
local sc_close = make_syscall(6)
local sc_getsockopt = make_syscall(118)
local sc_setsockopt = make_syscall(105)

-- STEP 0: socketpair (lapse does this in stage-1)
print("--- STEP 0: socketpair(AF_UNIX, SOCK_STREAM) ---")
local sockpair = memory.alloc(8)
local ok0 = pcall(function() sc_socketpair(1, 1, 0, sockpair) end)
local fd_a = 0; local fd_b = 0
if ok0 then
    fd_a = to_num(memory.read_dword(sockpair))
    fd_b = to_num(memory.read_dword(sockpair + 4))
end
print(string.format("  ok=%s fd_a=%d fd_b=%d", tostring(ok0), fd_a, fd_b))

-- STEP 1: evf_create kernel-object smoke test (14.10 law: alive)
print("--- STEP 1: evf_create('N17', flags=0xf00) ---")
local name = memory.alloc(8)
memory.write_byte(name, 0)
local flags = 0xf00
local evf_id = -1
pcall(function() evf_id = to_num(sc_evf_create(uint64(name), uint64(flags), uint64(0))) end)
print(string.format("  evf_create rv=%s (id=%s)", hexn(evf_id), tostring(evf_id)))
print("  (14.10 law: alive, id>=0; 14.23 N3b run did NOT sweep 538 directly)")
local evf_alive = (evf_id >= 0 and evf_id <= 1024)
if evf_alive then
    local rvset = 0
    pcall(function() rvset = to_num(sc_evf_set(uint64(evf_id), uint64(flags))) end)
    print(string.format("  evf_set(id, flags) rv=%s", hexn(rvset)))
    local rvdel = 0
    pcall(function() rvdel = to_num(sc_evf_delete(uint64(evf_id))) end)
    print(string.format("  evf_delete(id) rv=%s", hexn(rvdel)))
end
print("")

-- STEP 2: AF_INET6 socket for ip6_rthdr
print("--- STEP 2: socket(AF_INET6) ---")
local sd = -1
pcall(function() sd = to_num(sc_socket(28, 2, 0)) end)  -- AF_INET6=28, SOCK_RAW=2
print(string.format("  socket(AF_INET6, SOCK_RAW=2, 0) rv=%s fd=%s", hexn(sd), tostring(sd)))
if sd < 0 or sd > 99 then
    pcall(function() sd = to_num(sc_socket(28, 1, 0)) end)  -- SOCK_STREAM
    print(string.format("  socket(AF_INET6, SOCK_STREAM) rv=%s fd=%s", hexn(sd), tostring(sd)))
end

-- STEP 3: getsockopt_IPV6_RTHDR smoke
print("--- STEP 3: getsockopt(sd, IPV6_RTHDR) ---")
local IPV6_RTHDR = 36
local SOL_IPV6 = 41
local buf = memory.alloc(0x200)
for i = 0, 0x1FF, 4 do memory.write_dword(buf + i, 0x5A5A0000 + i) end
local rv3 = 0
local len3 = memory.alloc(4)
memory.write_dword(len3, 0x80)
if sd >= 0 and sd <= 99 then
    pcall(function() rv3 = to_num(sc_getsockopt(uint64(sd), uint64(SOL_IPV6), uint64(IPV6_RTHDR), uint64(buf), uint64(len3))) end)
end
print(string.format("  getsockopt sd=%s rv=%s len=%s", tostring(sd), hexn(rv3), tostring(to_num(memory.read_dword(len3)))));
local touched = 0
for i = 0, 0x7F, 4 do
    local v = to_num(memory.read_dword(buf + i))
    if v ~= (0x5A5A0000 + i) then touched = touched + 1 end
end
print(string.format("  rthdr buffer touched: %d/32 dwords (law: 0-touch without confusion)", touched))
print("")

print("--- STEP 4: verdict ---")
print("  14.23 lapse stage-2 breakdown was: after 'Double-free AIO' print,")
print("  before '[+] Leak kernel addresses' print. The N17 isolated re-run")
print("  of the 4 kexploit stage-2 kernel calls tells which one gates.")
print("  Look at: (1) evf_create alive? (2) AF_INET6 raw socket alive?")
print("  (3) getsockopt(IPV6_RTHDR) touch shape?")
print("")
print("=== N17 complete ===")
