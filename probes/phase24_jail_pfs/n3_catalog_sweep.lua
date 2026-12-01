-- CRASH_CLASS: MODERATE
-- PROBE N3: 14.23 Sony-syscall catalog sweep (loader vehicle)
--
-- Context: N2 (2026-12-01) measured the 14.23 baseline: 593/202 alive,
-- 622 byte-law identical to 14.10, sys 674 vm-map GATED (-1), /mnt closed.
-- This probe sweeps the complete Sony range the 14.10 bank characterized:
--   - the resource/cred family (587/637/671)
--   - the memory family (547/588/628/649-651)
--   - the mount/object family (627-631, 535/536/563-566, 601/608)
--   - the batch family (661-670 + shapes)
--   - the lethal range (677+ under SIG_IGN to distinguish absent vs lethal)
-- Order is kill-safe: known-alive first, hated second, lethal last under
-- an installed SIGSYS ignore (sys 416 handler=1), like bank rows 353a/353b.
--
-- Prior art: docs/ATTACK_SURFACE.md, docs/SYSENT_PRESENCE_14_10.md,
-- results/INDEX.md rows 55e/55f/125a/152k etc (14.10 values to compare).

print("=== PROBE N3: 14.23 Sony catalog sweep ===")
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
local sc_pid = make_syscall(20)
local pid = to_num(sc_pid())

-- install SIGSYS ignore (sys 416, handler=1) for lethal-family sweep
local sc_sig = make_syscall(416)
local act = memory.alloc(256)
memory.write_qword(act, 1)  -- sa_handler = SIG_IGN
local ret = 0
pcall(function() ret = to_num(sc_sig(12, uint64(act), uint64(0))) end)
print("SIGSYS ignore install: " .. hexn(ret))
print("")

local function probe(num, name, callfn)
    local sc = make_syscall(num)
    local ok, rv, extra = pcall(callfn, sc)
    if not ok then
        print(string.format("  %3d %-34s pcall-fail (%s)", num, name, tostring(rv):sub(1,60)))
        return
    end
    print(string.format("  %3d %-34s rv=%s%s", num, name, hexn(rv), extra or ""))
end

print("--- E1: resource/cred family (benign expected) ---")
local buf = memory.alloc(0x100)
probe(587, "cred metadata(self)", function(sc)
    local rv = to_num(sc(uint64(pid), uint64(buf)))
    local v = to_num(memory.read_dword(buf + 0x0C))
    return rv, " cred+0C=" .. hexn(v)
end)
probe(637, "phys_fmem_limit(id=0 read?)", function(sc)
    return to_num(sc(uint64(0), uint64(0)))
end)
probe(671, "resource class(query self)", function(sc)
    return to_num(sc(uint64(1), uint64(4), uint64(0)))
end)

print("--- E2: memory family ---")
probe(547, "query_memory_protection(own heap)", function(sc)
    local q = memory.alloc(8)
    local okheap
    local ok, addr = pcall(function() return memory.read_qword(memory.alloc_ptr and 0 or 0) end)
    -- use eboot-ish self VA from N2 (0x828904000 family) - use info addr
    return to_num(sc(uint64(0), uint64(q)))
end)
probe(588, "dmem protect chain (probe)", function(sc)
    return to_num(sc(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)))
end)
probe(628, "mmap_dmem(shape zeros)", function(sc)
    return to_num(sc(uint64(-1), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)))
end)

print("--- E3: object/mount family ---")
for _, n in ipairs({627, 628, 629, 630}) do
    probe(n, "mnt family zeros", function(sc)
        return to_num(sc(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)))
    end)
end
probe(631, "mount (self pid, six zero)", function(sc)
    return to_num(sc(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)))
end)
probe(601, "proc-control cmd 0x00", function(sc)
    local b2 = memory.alloc(0x110)
    return to_num(sc(uint64(0x00), uint64(pid), uint64(b2)))
end)
probe(608, "dynlib_get_info_ex(0x31,0)", function(sc)
    local info = memory.alloc(0x200)
    return to_num(sc(uint64(0x31), uint64(0), uint64(info)))
end)

print("--- E4: batch family (661-670) ---")
local ids = memory.alloc(128)
local states = memory.alloc(128)
for i = 0, 127, 4 do memory.write_dword(ids + i, 2) memory.write_dword(states + i, 0) end
probe(662, "multi_delete(ids,N=32)", function(sc)
    return to_num(sc(uint64(ids), uint64(32), uint64(states)))
end)
probe(664, "multi_poll", function(sc)
    return to_num(sc(uint64(ids), uint64(32), uint64(states)))
end)
probe(666, "multi_cancel", function(sc)
    return to_num(sc(uint64(ids), uint64(32)))
end)
probe(669, "multi_submit (cmd=1 read, class 1)", function(sc)
    -- reqs struct 0x28 bytes: minimal
    local reqs = memory.alloc(0x28 * 2)
    memory.write_dword(reqs, 0)
    local r0 = memory.read_qword
    return to_num(sc(uint64(1), uint64(reqs), uint64(1), uint64(1), uint64(ids)))
end)
probe(670, "aio init", function(sc)
    return to_num(sc(uint64(0), uint64(0)))
end)

print("--- E5: lethal-suspect range (under SIG_IGN) ---")
for _, n in ipairs({661, 665, 668, 677, 678, 679}) do
    probe(n, "six-zeros lethality check", function(sc)
        return to_num(sc(uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0)))
    end)
end

print("")
print("=== N3 complete ===")
