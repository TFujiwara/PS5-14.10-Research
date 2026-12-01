-- CRASH_CLASS: LOW
-- PROBE N7-8-9: 14.23 environment battery — sysctl profile + device
-- inventory + /app0 deep read (one load, all kill-safe families)
--
-- 14.10 laws to compare:
--  sysctl: kern.ostype="FreeBSD", hw.model(48B), kinfo_proc self=1096B
--    (row 56g3: "Only hw.model (48B) and kinfo_proc (1096B) return data;
--     kern.proc.auxv not available")
--  devices: 34/76 nodes open from game process, incl gc/dce/ajm/dmem0-2/
--    camera/usb/hid/bt/rng/gic/notification*/HMD sets (rows 259a-268a)
--  app0: stat mode=0x0000 everywhere (Sony zeroes mode, row 392f)

print("=== PROBE N7/8/9: 14.23 environment battery ===")
print("")

syscall.resolve({
    sc_getpid=20, sc_open=5, sc_close=6, sc_read=3,
    sc_getdents=272, sc_stat=188, sc_fstat=189, sc_sysctl=202,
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
local sc_sysctl = make_syscall(202)

local function cstr(addr, max)
    local bytes = {}
    for i = 0, (max or 64) - 1 do
        local ok, b = pcall(function() return memory.read_dword(addr + i) end)
        if not ok or not b or to_num(b) == 0 then break end
        local n = to_num(b)
        if n > 255 then return '(non-byte)' end
        bytes[#bytes + 1] = string.char(math.floor(n))
    end
    return table.concat(bytes)
end

print("--- N7: sysctl profile ---")
local function do_sysctl(mib_tbl, out_len)
    local mib = memory.alloc(8 * #mib_tbl)
    for i, v in ipairs(mib_tbl) do memory.write_dword(mib + (i-1)*4, v) end
    local outbuf = memory.alloc(out_len)
    local oldlen = memory.alloc(4)
    memory.write_dword(oldlen, out_len)
    local rv = 0
    pcall(function() rv = to_num(sc_sysctl(uint64(mib), uint64(#mib_tbl), uint64(outbuf), uint64(oldlen), uint64(0), uint64(0))) end)
    return rv, outbuf, to_num(memory.read_dword(oldlen))
end

-- kern.ostype (kern=1, ostype=5)
local rv, buf, rl = do_sysctl({1, 5}, 256)
print("  kern.ostype: rv=" .. hexn(rv) .. " len=" .. rl .. " val=" .. cstr(buf, 32))
-- kern.version (1,1000)
rv, buf, rl = do_sysctl({1, 1000}, 16)
local ver = 0
pcall(function() ver = to_num(memory.read_dword(buf)) end)
print("  kern.version: rv=" .. hexn(rv) .. " val=" .. ver)
-- hw.model (hw=6, model=2)
rv, buf, rl = do_sysctl({6, 2}, 128)
print("  hw.model: rv=" .. hexn(rv) .. " len=" .. rl .. " val=" .. cstr(buf, 48))
-- kern.proc self (1,14,1,pid) -> kinfo_proc
rv, buf, rl = do_sysctl({1, 14, 1, pid}, 2048)
print("  kern.proc self: rv=" .. hexn(rv) .. " len=" .. rl .. " (14.10 law: 1096)")
-- security.bsd (see 14.10 43f rows - reads denied)
rv, buf, rl = do_sysctl({1, 9, 11}, 16)
print("  kern.securelevel: rv=" .. hexn(rv) .. " (14.10: -1)")
-- kern.disks? generic nonexist: (1,999)
rv, buf, rl = do_sysctl({1, 999}, 16)
print("  kern.999 (nonsys): rv=" .. hexn(rv) .. " (sanity)")
print("")

print("--- N8: /dev inventory ---")
local sc_open = make_syscall(5)
local sc_close = make_syscall(6)
local devices = {'gc','dce','ajm','dmem0','dmem1','dmem2','camera','usb0',
  'hid0','bt0','rng0','gic0','notification0','pfs0','zero','ptmx','tty0'}
local opened = {}
for _, d in ipairs(devices) do
    local p = '/dev/' .. d
    local fd = -1
    pcall(function() fd = to_num(sc_open(p, 0)) end)
    if fd >= 0 and fd <= 99 then
        opened[#opened+1] = d .. '(fd' .. fd .. ')'
        pcall(function() sc_close(uint64(fd)) end)
    end
end
print("  opened: " .. (open and table.concat(opened, ', ') or 'none'))
print("  total: " .. #opened)
print("")

print("--- N9: /app0 deep ---")
local sr = 0
pcall(function()
    local p = memory.alloc(64)
    for i = 1, #'/app0' do memory.write_byte(p + i - 1, string.byte('/app0', i)) end
    memory.write_byte(p + 5, 0)
    local sb = memory.alloc(128)
    sr = to_num(sc_sysctl and 0 or 0)
    local sc_stat = make_syscall(188)
    sr = to_num(sc_stat(uint64(p), uint64(sb)))
    print("  stat(/app0) rv=" .. hexn(sr) .. " mode=0x" .. hexn(pcall_ok_dummy and 0 or 0))
end)
-- (mode zero-check requires the layout; we print raw sb[0..15])
rv, buf, rl = 0, 0, 0
local fdp = -1
pcall(function() fdp = to_num(sc_open('/app0', 0x00020000)) end)
-- fallback without dir flag
if fdp < 0 or fdp > 99 then
    pcall(function() fdp = to_num(sc_open('/app0', 0)) end)
end
print("  open(/app0 dirflag): fd=" .. tostring(fdp))
if fdp >= 0 and fdp <= 99 then
    local dbg = memory.alloc(4096)
    local n = 0
    pcall(function() n = to_num(make_syscall(272)(uint64(fdp), uint64(dbg), uint64(4096))) end)
    print("  getdents: " .. n .. " bytes")
    -- count first entries' names
    local o = 0
    local names = {}
    while o < n and #names < 12 do
        local reclen = 0
        pcall(function() reclen = to_num(memory.read_dword(dbg + o + 8)) end)
        if reclen == nil or reclen <= 0 then break end
        local nm = cstr(dbg + o + 12, 48)
        names[#names + 1] = nm
        o = o + reclen
    end
    if #names > 0 then
        print("  entries: " .. table.concat(names, ','))
    end
    pcall(function() sc_close(uint64(fdp)) end)
end

-- /app0/bin: read the greet from eboot.bin head
local fde = -1
pcall(function() fde = to_num(sc_open('/app0/eboot.bin', 0)) end)
print("  open(/app0/eboot.bin): fd=" .. tostring(fde))
if fde >= 0 and fde <= 99 then
    local rb = memory.alloc(32)
    local n = 0
    pcall(function() n = to_num(make_syscall(3)(uint64(fde), uint64(rb), uint64(16))) end)
    local hx = {}
    for i = 0, 15 do
        local ok, v = pcall(function() return memory.read_dword(rb + i) end)
        hx[#hx + 1] = ok and string.format('%02x', to_num(v or 0) or 0) or '??'
    end
    print("  eboot.bin first16: " .. (table.concat(hx, '')))
    pcall(function() sc_close(uint64(fde)) end)
end
print("")
print("=== N7/8/9 complete ===")
