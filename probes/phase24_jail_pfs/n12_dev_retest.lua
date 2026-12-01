-- CRASH_CLASS: LOW
-- PROBE N12: /dev inventory RE-TEST — the contradiction between N8
-- (0/17 opened) and N3c-C7a (/dev/zero fd=22 opened) is the target.
--
-- Hypothesis: N8's shapes used flags=0 for ALL devices; N3c's C7a used
-- the same flags=0 yet succeeded on /dev/zero. Possible cause: the N8
-- loop's pcall swallowed a shared error (each iteration re-used a
-- shared sc_open binding, or an early failure poisoned the list, or the
-- write-buffer trick for each path differed). This retest uses the IET
-- loader path-build (syscall.sc_open helper directly, like 05_file_recon)
-- and prints EACH open's errno-ish shape so the contradiction resolves.

print("=== PROBE N12: /dev re-test (contradiction check) ===")
print("")

syscall.resolve({
    sc_getpid=20, sc_open=5, sc_close=6, sc_read=3,
})

local function to_num(v)
    if type(v) == "table" and v.tonumber then return v:tonumber() end
    return tonumber(v) or 0
end

-- use the loader's sc_open helper (proven by 05_file_recon + N1's /app0)
local opened, failed = {}, {}
local DEVS = {'zero','ptmx','tty0','tty1','tty2','gc','dce','ajm','dmem0',
  'dmem1','dmem2','camera0','usb0','hid0','bt0','rng0','gic0',
  'notification0','pfs0','console0','np0','sce_ckpt'}
for _, d in ipairs(DEVS) do
    local fd = -1
    local ok, err = pcall(function()
        fd = to_num(syscall.sc_open('/dev/' .. d, 0))
    end)
    if ok and fd >= 0 and fd <= 99 then
        opened[#opened+1] = d .. '(' .. fd .. ')'
        pcall(function() syscall.sc_close(fd) end)
    else
        failed[#failed+1] = d .. (ok and ('=' .. tostring(fd)) or ('=' .. tostring(err):sub(1,40)))
    end
end
print("  OPENED (" .. #opened .. "): " .. (table.concat(opened, ' ') ~= '' and table.concat(opened, ' ') or '<none>'))
print("  FAILED (" .. #failed .. "): " .. table.concat(failed, ' '))
print("")

-- extra: the N3c C7a exact shape учет (open /dev/zero ONE more time,
-- then out-of-line read it — is fd=22 alive repeatedly?)
local fd2 = -1
pcall(function() fd2 = to_num(syscall.sc_open('/dev/zero', 0)) end)
print("  /dev/zero re-open: fd=" .. tostring(fd2))
if fd2 >= 0 and fd2 <= 99 then
    local rb = memory.alloc(16)
    local n = 0
    pcall(function() n = to_num(syscall.sc_read(fd2, rb, 8)) end)
    print("  read(8) from /dev/zero: n=" .. tostring(n) .. " (zero device reads 0s/EOF)")
    pcall(function() syscall.sc_close(fd2) end)
end
print("")
print("=== N12 complete ===")
