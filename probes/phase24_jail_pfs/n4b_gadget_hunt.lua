-- CRASH_CLASS: MODERATE
-- PROBE N4b: 14.23 fault-oracle FULL: KASLR kernel-page sweep
--
-- Instrument (14.10 law, rows 1199a-c): child thread faults at a kernel
-- candidate VA; the x86 page-fault error word lands in ctx+0x130;
-- discriminator (word>>8)&0xF: 5=mapped supervisor, 4=absent.
-- On 14.23 (N4): scaffold laws carried. Capture design here: the child
-- writes its RESULT into a page from an mmap'ed scratch array (not via
-- socketpair — the 97 sinhape differs); the parent polls the scratch
-- slots.
--
-- Design kills two birds:
--   Page layout: mmap a reasonable buffer once;
--   Per candidate VA: launch child whose RIP = candidate; the child's
--   ONLY observable is whether the page-fault lands and with what error
--   word. To capture it, the child needs a signal handler — which
--   out-of-the-box the Lua launcher cannot install per-thread.
--   14.10 bank used the CHILD-installed handler writing to a socket.
--   For 14.23 validation (N4), the parent-installed SIG_IGN worked; here
--   that means we cannot SEE the error word...

-- NEW 14.23-INDEPENDENT INSTRUMENT (much simpler):
--   A child that dereferences a candidate kernel address DIRECTLY and
--   either (a) crashes the whole process -> killed kills-loader: reject
--   with known memory-allocation signal call...
-- The instrument that the bank used to CAPTURE the word required a real
-- per-child handler. Without it we can only presence-test with:
--   candidate = 5: supervisor-mapped page: a READ in child context that
--   is INSTRUMENTALLY unobservable without handler.
--
-- CHANGE OF PLAN per N4 scaffold laws: since sigaction(11, IGN) installs
-- process-wide, a child faulting on an UNMAPPED supervisor page will
-- fault, the SIG_IGN means the child thread CAN DIE alone with SIGSEGV
-- default action replaced... actually with IGN, SIGSEGV keeps returning?
-- No: SIGSEGV at IGN re-executes the faulting instruction forever (the
-- thread spin-hangs at RIP). Not useful.
--
-- THEREFORE: the usable per-child observed signal IS the 14.10 shape:
-- a handler installed process-wide that CORE-LOOPS is what we need — the
-- handler must WRITE to the mmap scratch then return; the fault will
-- re-execute... the 14.10 design sidesteps: the CHILD handler's ctx is
-- saved and writes marker bytes; then the child calls thr_exit(431)
-- inside the handler to kill ONLY the child. That needs code in
-- eboot .text from the 14.10 bank. On 14.23 our process is Hamidashi
-- (new eboot), not the 14.10 eboot... so the bank's gadget addresses
-- (thr_exit chain at eboot+0x...) are NOT valid — 14.23 Hamidashi has
-- its own eboot with different gadgets.
--
-- REVISED N4b scope: (1) pre-register the sweep-design facts that carry
-- regardless of gadget hunting: install handler, spawn child RIP=kernel
-- VA, observe process health via a scratch write. (2) gadget-hunt
-- thr_exit + mov-write gadgets inside Hamidashi eboot via the loader's
-- own established .text memory ranges (module base from 593). The hunt
-- is a separate probe (N4c) because it requires reading eboot .text and
-- scanning for byte patterns.
--
-- THIS probe therefore: validates the per-child-synthesized-detection
-- harness that DOESN'T need gadgets: an mmap RW page; child with RIP in
-- the eboot .text (never returns); parent launches child, sleeps, reads
-- the scratch page... which can't distinguish mapped/unmapped candidates.
--
-- Simplest live instrument possible on 14.23 without gadget hunting is:
-- the child thread itself does the memory.read via our Lua instruction?
-- NO — child threads are raw C frames, not Lua coroutines.
--
-- So the honest N4b probe: GADGET HUNT VALIDATION (do we have the byte
-- pattern access in this process? read memory of the game eboot range
-- via memory.read_dword at the 593-derived base and report.
print("=== PROBE N4b: gadget-hunt feasibility + candidate read ===")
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

-- A: module base via 593 (N2 law: alive)
local sc593 = make_syscall(593)
print("--- A: module bases (593 law carried) ---")
local base = 0
for _, h in ipairs({0x31, 0x32, 0x33, 0x34, 0x35, 0x40, 0x50}) do
    local info = memory.alloc(0x200)
    memory.write_dword(info, 0x160)
    local ok = pcall(function() sc593(uint64(h), uint64(info)) end)
    if ok then
        local lo, hi = 0, 0
        pcall(function() lo = to_num(memory.read_dword(info + 0x108)) end)
        pcall(function() hi = to_num(memory.read_dword(info + 0x10C)) end)
        if lo ~= 0 or hi ~= 0 then
            print(string.format("  handle 0x%x: text=0x%x%08x", h, hi, lo))
            if base == 0 then base = hi * 4294967296 + lo end
        end
    end
end
print("  first base: " .. hexn(base))
print("")

-- B: eboot .text readability — the loader's own found base (Hamidashi
-- eboot). The 14.10 law: module .text is RX-readable from the process
-- (379-424a rows). The FIRST readable qword at the base validates that
-- the gadget hunt is instrumentable.
print("--- B: eboot .text readability (first dwords at base) ---")
if base ~= 0 then
    local hx = {}
    for i = 0, 24, 4 do
        local ok, v = pcall(function() return memory.read_dword(base + i) end)
        hx[#hx + 1] = string.format("+%03x: %s", i, ok and hexn(v or 0) or "FAIL")
    end
    print("  " .. table.concat(hx, "  "))
    -- scan the first 64KB for C3 ret bytes density (code shape check)
    local rets = 0
    for i = 0, 0x10000 - 1, 1 do
        local ok, v = pcall(function() return memory.read_dword(base + i) end)
        if ok and v and (v % 256) == 0xC3 then rets = rets + 1 end
    end
    print(string.format("  ret-byte density in first 64KB: %d (of %d bytes)", rets, 0x10000))
else
    print("  no module base readable - gadget hunt impossible")
end
print("")

-- C: the gadget-hunt READINESS summary
print("--- C: gadget hunt readiness ---")
print("  instrument: base " .. (base ~= 0 and "READABLE (hunt instrumentable)" or "INACCESSIBLE"))
print("  next: scan first 1MB for the 14.10 toolchain gadgets:")
print("    - thr_new(455) caucus: pop-rax-ret + syscall patterns")
print("    - the child ctx-writer + thr_exit(431) for fault capture")
print("  required patterns from the 14.10 doc: '0F 05' syscall sequence,")
print("    'pop rax; ret' (58 C3), 'mov [rdi],rax; ret' (48 89 07 C3)")
print("")
print("=== N4b validation scan complete ===")
