-- CRASH_CLASS: LOW (the 14.10 law: every /dev/gc ioctl answered or -1 —
-- nothing killed the process across 32M calls; dmem family may differ)
-- PROBE N13: 14.23 ioctl surface of the OPEN device family (gc/dce/dmem)
--
-- 14.10 laws for /dev/gc: group 0x81 commands answered 25 struct-filling
-- commands (lengths 4-0x888), wrote small constants, rejected null
-- pointers, and NOTHING followed an address from the struct (rows
-- 273a-287a, 56m). /dev/dce answered one inert 8-byte command 0x80088209.
-- /dev/dmem0-2 map but read/write paths dead (376a-381a).
--
-- This probe re-runs the command-group inventory on 14.23 vc the N12
-- open fds: a representative sweep of the gc 0x81 group (low, mid, high
-- bytes) + dce 0x8008 std info commands + dmem0 ioctls probe. The full
-- 32M-command sweep of 14.10 is preserved as a follow-up; this battery
-- is the first-order map: which command groups still answer.

print("=== PROBE N13: 14.23 ioctl surface (open family) ===")
print("")

syscall.resolve({
    sc_getpid=20, sc_open=5, sc_close=6, sc_ioctl=54, sc_read=3,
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
local sc_ioctl = make_syscall(54)
local sc_open = syscall.sc_open
local sc_close = syscall.sc_close

-- open the three key devices
local fds = {}
for _, d in ipairs({'gc', 'dce', 'dmem0', 'dmem1', 'zero'}) do
    local fd = -1
    pcall(function() fd = to_num(sc_open('/dev/' .. d, 0)) end)
    if fd >= 0 and fd <= 99 then fds[d] = fd end
end
for d, fd in pairs(fds) do print("  open " .. d .. " = fd " .. fd) end
print("")

local buf = memory.alloc(0x1000)
for i = 0, 0xFFF, 4 do memory.write_dword(buf + i, 0xBEEF0000 + i) end -- sentinel

local function try_ioctl(dev, cmd, sz)
    local fd = fds[dev]
    if not fd then return 'no-fd', '-' end
    local rv = 0
    pcall(function() rv = to_num(sc_ioctl(uint64(fd), uint64(cmd), uint64(buf))) end)
    -- check whether the buffer was touched (first 16 bytes)
    local touched = 0
    for i = 0, 15, 4 do
        local v = to_num(memory.read_dword(buf + i))
        if v ~= (0xBEEF0000 + i) then touched = touched + 1 end
    end
    -- restore sentinels
    for i = 0, 15, 4 do memory.write_dword(buf + i, 0xBEEF0000 + i) end
    return hexn(rv), tostring(touched), cmd, sz
end

print("--- A: /dev/gc group 0x81 sample sweep (14.10: 25 live commands) ---")
local gc_group_cmds = {
  0x8103, 0x8104, 0x8108, 0x8110, 0x8118, 0x8120, 0x8128, 0x8130,
  0x8140, 0x8150, 0x8160, 0x8188, 0x8190, 0x81D0, 0x81E0, 0x8102,
}
for _, cmd in ipairs(gc_group_cmds) do
    local rv, touched = try_ioctl('gc', cmd, 16)
    print(string.format("  gc cmd=0x%x rv=%s touched=%s", cmd, rv, touched))
end
print("  (14.10 law: ~25 struct-filling commands in 0x81 group, lengths 4-0x888)")
print("")

print("--- B: /dev/dce info cmd (14.10: 0x80088209 inert) ---")
local rv, touched = try_ioctl('dce', 0x80088209, 8)
print("  dce 0x80088209 rv=" .. rv .. " touched=" .. touched)
print("")

print("--- C: /dev/dmem0 probe (14.10 law: mmap ok, ioctl/read dead) ---")
for _, cmd in ipairs({0xC0048125, 0x40048125, 0x8125}) do
    local rv, touched = try_ioctl('dmem0', cmd, 16)
    print(string.format("  dmem0 cmd=0x%x rv=%s touched=%s", cmd, rv, touched))
end
print("")

print("--- D: FIO cmds sanity (alive on both) ---")
for _, cmd in ipairs({0x200066D2, 0x20007408, 0x2000740C}) do
    local rv, touched = try_ioctl('gc', cmd, 8)
    print(string.format("  gc FIO family cmd=0x%x rv=%s touched=%s", cmd, rv, touched))
end
print("")
print("=== N13 complete (ioctl first-order map) ===")
