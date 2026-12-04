-- CRASH_CLASS: LOW
-- PROBE p896: discovery sweep of the 14.23-side syscalls BEYOND 690
--
-- prior art:
--   CUSTOM_SYSCALL_AUDIT.md: 14.22 has 690 sysent entries; 13.60 has 735 entries
--     (13.60 CSV tail names wait6/pipe2/ppoll/get_phys_page_size/ioreq/mmap2/
--     virtual_query_by_pid at 677-734, with 695-699 nosys)
--   syscall_isolation_sweep (14.10, 2026-10-20): 677-734 each KILLED on 14.10;
--     the 1335a reading says a present handler that faults on args dies
--     the same as a past-the-end slot — only SIG_IGN-installed probes
--     discriminate
--   56j (14.10): the CANONICAL call shape for sigaction(416) with SIG_IGN is
--     verified to work there
--
-- motivation: the 14.23 kernel image grew 102 -> 130 MB (audit + oracle). If any
-- of that growth added NEW sysent rows above 690, those rows are a surface the
-- 14.22 audit never covered and a path to new kernel primitives. Sigaction 416
-- first installs SIG_IGN for SIGSYS so nosys rows don't kill the loader.
--
-- scope: numbers 677..820 with 6 zero args. Classify:
--   -1  = nosys (silent -1 after SIG_IGN installed) OR absent slot
--    0  = success — flags a real handler
--   any other value = real handler with its own semantics
--   DEAD  = hostile kill (a present handler faulting on args)
--
-- secondary: numbers 1..676 re-probed only at the tail (670-676) as sanity
-- (all should return their known values); if they do, the loader is healthy
-- and the -1 column for 677-820 means what it says.

print("=== PROBE p896: sysent tail discovery 677-820 ===")
print("")

local function to_num(v)
    if type(v) == "table" and v.tonumber then return v:tonumber() end
    return tonumber(v) or 0
end
local function mk(n)
    local t = {}
    for k, v in pairs(syscall.pipe) do t[k] = v end
    setmetatable(t, getmetatable(syscall.pipe))
    t.syscall_no = n
    return t
end
local function N(v)
    if v == nil then return nil end
    if type(v) == "table" then
        local h, l = v.h, v.l
        if h and h >= 0x80000000 then h = h - 0x100000000 end
        return h * 4294967296 + (l or 0)
    end
    if type(v) == "number" then
        if v >= 0x8000000000000000 then v = v - 0x10000000000000000 end
        return v
    end
    return tonumber(v) or 0
end
local function wq(a, v) pcall(function() memory.write_qword(uint64(a), uint64(v)) end) end
local function wd(a, v) pcall(function() memory.write_dword(uint64(a), uint64(v)) end) end

local stub = syscall.pipe.fn_addr
local pid = N(native.fcall_with_rax(stub, 20))
print("pid=" .. pid)
local function alive() return N(native.fcall_with_rax(stub, 20)) == pid end

-- ===== A: install SIG_IGN for SIGSYS (signal 12) =====
print("--- A: sigaction(416) SIG_IGN for signal 12 ---")
local sc416 = mk(416)
local sa_buf = memory.alloc(32)
wq(sa_buf, uint64(1))  -- sa_handler = 1 == SIG_IGN
for i = 8, 28, 4 do wd(to_num(sa_buf) + i, 0) end
local ok, ret = pcall(function() return sc416(uint64(12), uint64(to_num(sa_buf)), uint64(0)) end)
print("  sigaction(12,SIG_IGN) ok=" .. tostring(ok)
      .. " ret=" .. tostring(ok and N(ret)))
if not alive() then print("DEAD after sigaction"); print("=== DEAD ===") return end

-- ===== B: sanity at the audited tail (670-676) =====
print("--- B: sanity calls 670-676 (expect known 14.22-shaped returns) ---")
for _, nnum in ipairs({670, 671, 672, 673, 674, 675, 676}) do
    local scn = mk(nnum)
    ok, ret = pcall(function() local s = scn;
        return s(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)) end)
    local rv = ok and N(ret) or -999
    print(string.format("  %d: ret=%s %s", nnum, tostring(rv), alive() and "" or "*DEAD*"))
    if not alive() then print("=== DEAD ===") return end
end
print("")

-- ===== C: the discovery sweep 677-820 =====
print("--- C: syscalls 677-820 with 6 zeros (SIG_IGN installed) ---")
local results = {}
for nnum = 677, 820 do
    local scn = mk(nnum)
    ok, ret = pcall(function()
        return scn(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0))
    end)
    local rv = ok and N(ret) or -999
    results[#results + 1] = { n = nnum, rv = rv }
    print(string.format("  %d: ret=%s %s", nnum, tostring(rv), alive() and "" or "*DEAD*"))
    if not alive() then
        print("=== DEAD at syscall " .. nnum .. " ===")
        return
    end
end
print("")
print("--- SUMMARY: nonzero returns ---")
for _, row in ipairs(results) do
    if row.rv and row.rv ~= -1 and row.rv ~= 0 and row.rv ~= -999 then
        print(string.format("  %d -> %s", row.n, tostring(row.rv)))
    end
end

print("")
print("=== p896 COMPLETE ===")
