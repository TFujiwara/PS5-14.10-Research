-- CRASH_CLASS: LOW
-- PROBE p901: READ-after-mmap on the 14.23 fresh MAP_SHARED region
--
-- Resolution: the p900 shape kills on ANY write after mmap. Read vs write is
-- the decisive discriminator: if reads over the SAME mmap region survive and
-- return clean values, the kernel maps the page but its WRITE PTE path is
-- guarded — that is page-granular kernel protection reachable from userland;
-- central for the kernel-RW exploration. If reads die too, the whole
-- mmap return path is hostile.
--
-- The key additional juga: what does the read RETURN? If the fresh mmap has
-- garbage (uninitialized leak: upstream's 1199-era canon says fresh mmap is
-- zero-filled; a nonzero readback = KERNEL LEFTOVER HEAP DISCLOSURE) that is
-- itself a finding.

print("=== PROBE p901: READ-after-mmap discriminator (14.23) ===")
print("")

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
local function mk(n)
    local t = {}
    for k, v in pairs(syscall.pipe) do t[k] = v end
    setmetatable(t, getmetatable(syscall.pipe))
    t.syscall_no = n
    return t
end
local function rd(a)
    local ok, v = pcall(function() return memory.read_dword(uint64(a)) end)
    if ok then return N(v) end return nil
end
local function wd(a, v) pcall(function() memory.write_dword(uint64(a), uint64(v)) end) end
local function wq(a, v) pcall(function() memory.write_qword(uint64(a), uint64(v)) end) end
local function get_hi_lo(val)
    if type(val) == "table" and val.h then return val.h, val.l end
    return 0, N(val)
end

local stub = syscall.pipe.fn_addr
local pid = N(native.fcall_with_rax(stub, 20))
print("pid=" .. pid)
local function alive() return N(native.fcall_with_rax(stub, 20)) == pid end

local sa = memory.alloc(0x20)
wd(N(sa), 1); wd(N(sa)+8, 0); wd(N(sa)+16, 0)
pcall(function() mk(416)(uint64(11), sa, uint64(0)) end)
pcall(function() mk(416)(uint64(12), sa, uint64(0)) end)

print("[1] mmap 0x4000/prot=3/flags=0x1002 (the canonical p99 shape)")
local sc_mmap = mk(477)
local pb_res = sc_mmap(uint64(0), uint64(0x4000), uint64(3),
    uint64(0x1002), uint64(0xFFFFFFFF), uint64(0))
local pbh, pbl = get_hi_lo(pb_res)
print("  hi=" .. tostring(pbh) .. " lo=" .. tostring(pbl))
if pbh >= 0xFFFF0000 then print("FATAL mmap"); return end
local pb = pbl
print("  pb=" .. tostring(pb))
print("  alive post-mmap: " .. tostring(alive()))

print("")
print("[2] READ 32 dwords from the fresh region (NO WRITES)")
local nonzero = 0
local zeros = 0
for i = 0, 31 do
    local v = rd(pb + i * 4)
    if v == nil then
        print(string.format("  read[%2d] @0x%08X: READ FAILED (returned nil)", i, pb + i*4))
    else
        if v == 0 then zeros = zeros + 1
        else nonzero = nonzero + 1 end
        if v ~= 0 then
            print(string.format("  read[%2d] @0x%08X: 0x%08X  <-- NONZERO", i, pb + i*4, v))
        end
    end
    if not alive() then
        print(string.format("      (loader died after read[%d])", i))
        print("=== DEAD — reads kill too ===")
        return
    end
end
print(string.format("  read sweep: zeros=%d nonzero=%d (out of 32)", zeros, nonzero))
print("  alive after 32 reads: " .. tostring(alive()))

print("")
print("[3] read the LAST page of the 4-block (offset 0x3F00)")
for i = 0, 7 do
    local v = rd(pb + 0x3F00 + i * 4)
    print(string.format("  read[0x3F00+%2d]: %s", i, tostring(v)))
end
print("  alive: " .. tostring(alive()))

print("")
print("[4] WRITES: try ONE memory.write_dword (the discrete, p99c bisection shape)")
local ok, err = pcall(function() wd(pb, 0x41424344) end)
print("  write_wd: ok=" .. tostring(ok) .. (ok and "" or (" err=" .. tostring(err))))
print("  alive after 1 write: " .. tostring(alive()))
if alive() then
    -- read back: did it LAND?
    local v = rd(pb)
    print("  readback after write: 0x" .. string.format("%08X", v or 0)
          .. (v == 0x41424344 and "  <-- WRITE LANDED" or "  <-- write did not land"))
end

print("")
print("canary=" .. tostring(alive()))
print("=== p901 COMPLETE — read-vs-write discriminator on fresh mmap ===")
