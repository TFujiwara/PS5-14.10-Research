-- CRASH_CLASS: MODERATE
-- PROBE p831: netcontrol shape variation — discriminator for the
-- 0xafafafafafafb000 residue observed at +0xa0 (p830).
--
-- Discriminators:
--   D1: does the 0xaf pattern re-appear IDENTICALLY on repeated
--       zero-filled buffers with the SAME cmd? If YES it is a
--       deterministic kernel-side fill (bad); if it varies, it is
--       heap residue from OUR OWN alloc (benign).
--   D2: does the pattern change with cmd values 0..8? (the P3 audit
--       named an 8-op table with per-op lengths)
--   D3: does the buffer's own alloc become deterministic when we
--       alloc/free/alloc the same size repeatedly? (we control our
--       own userland heap — the kernel side is what we're measuring)
--
-- CRITICAL: the out buffer is a USERLAND buffer — the kernel only
-- WRITES what it wants to. If the kernel does NOT write, the bytes
-- remain as OUR buffer had them (zero). Any NON-ZERO bytes must have
-- come from the kernel. So the 0xaf pattern at +0xa0 came FROM THE
-- KERNEL WRITE PATH. That is a kernel-side leak candidate, unless the
-- pattern is a fixed magic fill.

print("=== PROBE p831: netcontrol residue discriminator ===")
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
local function mkbuf(sz)
    local b = memory.alloc(sz)
    for off = 0, sz - 8, 8 do memory.write_qword(b + off, 0) end
    return b
end

local sc_getpid = make_syscall(20)
local sc_99     = make_syscall(99)

print("pid = " .. to_num(sc_getpid))

-- D1: same cmd, 5 repeated writes
print("")
print("--- D1: repeat run with cmd=0, 5 rounds ---")
for round = 1, 5 do
    local outbuf = mkbuf(0x100)
    local nc = mkbuf(0xA0)
    local rv = nil
    pcall(function() rv = to_num(sc_99(uint64(0), uint64(nc), uint64(outbuf), uint64(0xA0))) end)
    local rec = {}
    local nz = 0
    for off = 0, 0xF8, 8 do
        local v = to_num(memory.read_qword(outbuf + off))
        if v ~= 0 then nz = nz + 1 end
        if nz <= 12 then rec[#rec+1] = "+" .. string.format("%x", off) .. "=" .. hexn(v) end
    end
    print(string.format("  r%d: rv=%s nz=%d %s", round, hexn(rv or -1), nz, table.concat(rec, " ")))
end

-- D2: cmd variation 0..8
print("")
print("--- D2: cmd sweep 0..8 ---")
for cmd = 0, 8 do
    local outbuf = mkbuf(0x100)
    local nc = mkbuf(0xA0)
    memory.write_qword(nc, cmd)          -- first qword = cmd
    local rv = nil
    pcall(function() rv = to_num(sc_99(uint64(0), uint64(nc), uint64(outbuf), uint64(0xA0))) end)
    local rec = {}
    local nz = 0
    for off = 0, 0xF8, 8 do
        local v = to_num(memory.read_qword(outbuf + off))
        if v ~= 0 then nz = nz + 1 end
        if nz <= 10 then rec[#rec+1] = "+" .. string.format("%x", off) .. "=" .. hexn(v) end
    end
    print(string.format("  cmd=%d rv=%s nz=%d %s", cmd, hexn(rv or -1), nz, table.concat(rec, " ")))
end

print("")
print("=== P831 complete ===")
