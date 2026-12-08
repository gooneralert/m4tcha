--[[
  Fully deobfuscated copy of the injected script:
  a Lua-source -> Luau-bytecode compiler with an in-memory injector.

  _G.IR.run(source, opts) compiles `source` into Luau instructions, finds a
  dead "carrier" closure that is already loaded in the game, overwrites that
  closure's code and constants in place so it runs the new bytecode, waits for
  it to fire, then restores the original bytes.

  Deobfuscation applied
  ---------------------
    1. string layer: all 962 literals were XOR-sealed with one static 16-byte
       key and rebuilt at runtime by xorDecode(); every call site now holds the
       plaintext.  xorDecode/XOR_KEY remain, unused, for reference.
    2. naming layer: every local had been renamed to a short sequential
       identifier and the whole file was one 90 KB line.  Locals are renamed by
       scope and the file is re-indented; no other token changed, so behaviour
       is identical to the input (tools/deob.py re-lexes this file and compares
       the two token streams).
    3. portability layer: the block below adapts the executor primitives the
       script assumes -- memory_read/memory_write type names, the getgc() entry
       shape, string.pack -- to the Matcha LuaVM documented at
       https://huoadf.github.io/matcha-docs/

  Naming caveat taken from the original: the four proto-offset constants read
  "swapped" against their use.  OFF_CODE (0x70) addresses the constant table
  (16-byte slots) and OFF_K (0x78) the instruction array (4-byte words), while
  OFF_SIZECODE (0xA8) is the constant count and OFF_SIZEK (0xAC) the
  instruction count.  The constants keep their recovered names; the locals that
  read them are named after what they actually hold (kPtr/code/sizek/sizecode).
]]

-- ==========================================================================
-- compatibility layer: Matcha LuaVM / executor API differences
-- --------------------------------------------------------------------------
-- The script needs four host primitives: memory_read, memory_write, getgc and a
-- loadstring-capable VM.  Matcha provides all of them, but two details differ
-- from the executor API this was written for:
--
--   1. memory type names.  Matcha accepts "int" (signed 32-bit), "uintptr_t",
--      "byte", "float", "double" and "string"; the script asks for "int32_t".
--      The wrappers below map the names and forward everything else unchanged.
--      Matcha also requires unsafe Luau execution to be enabled for these.
--   2. getgc() entry shape.  Matcha returns { key=, value=, type=, addr= }.  The
--      script reads entry.vtt (a GC value-type tag, 7 = closure) to tell a
--      closure apart from any other value stored under the same name, so the
--      tag is derived from entry.type here and vtt == 7 keeps meaning closure.
--
-- It also removes the pipeline's two biggest running costs: a getgc() call
-- walks the whole collector, so every name the script searches for is now
-- fetched in one batched scan, and the per-read pcall is skipped on hosts
-- that return 0 for an unmapped address (Matcha does).
-- ==========================================================================
local memory_read_raw, memory_write_raw, getgc_raw = memory_read, memory_write, getgc

local MEMORY_TYPE_ALIAS = {
  ["int32_t"] = "int", ["uint32_t"] = "int", ["int64_t"] = "int",
  ["size_t"] = "uintptr_t", ["ptr"] = "uintptr_t", ["pointer"] = "uintptr_t",
}

local function memory_read(kind, address, count)
  return memory_read_raw(MEMORY_TYPE_ALIAS[kind] or kind, address, count)
end

local function memory_write(kind, address, value)
  return memory_write_raw(MEMORY_TYPE_ALIAS[kind] or kind, address, value)
end

-- GC value-type tags as the script reads them off a gc entry: 3 number,
-- 5 string, 6 table, 7 closure/function.
local GC_TAG_OF_TYPE = {
  ["nil"] = 0, boolean = 1, number = 3, string = 5, table = 6,
  ["function"] = 7, userdata = 8, thread = 9,
}

-- getgc() walks the whole collector on every call.  The pipeline asks for
-- about a dozen different names while it searches (carrier candidates, the
-- import sweep, "new" for string harvesting), so the known set is fetched in
-- one batched scan and then served from a table.  A name the first walk did
-- not cover costs exactly one more scan.
local GC_QUERY_NAMES = {"Create", "Update", "Character", "Player", "Frame", "new"}
local gcIndex, gcScanned, gcListed = nil, nil, nil

local function gcTag(entries)
  for _, entry in ipairs(entries) do
    if entry.vtt == nil then
      entry.vtt = GC_TAG_OF_TYPE[entry.type]
    end
  end
  return entries
end

local function gcCollect(entries)
  local kept = 0
  for _, entry in ipairs(entries) do
    local key = entry.key
    if type(key) == "string" then
      local list = gcIndex[key]
      if not list then
        list = {}
        gcIndex[key] = list
      end
      list[#list + 1] = entry
      kept = kept + 1
    end
  end
  return kept
end

local function gcScan(names)
  gcIndex = gcIndex or {}
  gcScanned = gcScanned or {}
  local want = {}
  for _, name in ipairs(names) do
    if type(name) == "string" and not gcScanned[name] then
      gcScanned[name] = true
      want[#want + 1] = name
    end
  end
  if #want == 0 then
    return
  end
  if gcListed ~= false then
    local ok, entries = pcall(getgc_raw, want)
    if ok and type(entries) == "table" and(gcCollect(gcTag(entries)) > 0 or #want == 1) then
      gcListed = true
      return
    end
    if ok and type(entries) == "table" then
      if gcListed then
        return
      end
      -- a multi-name answer with no matches before list support was proven:
      -- real, or a host that drops the list argument?
      local probe = getgc_raw(want[1])
      if type(probe) == "table" and #probe > 0 then
        gcListed = false
      else
        gcListed = true
        return
      end
    else
      gcListed = false
    end
  end
  for _, name in ipairs(want) do
    local list = getgc_raw(name)
    if type(list) ~= "table" then
      list = {}
    end
    gcIndex[name] = gcTag(list)
  end
end

local function getgc(name)
  if type(name) ~= "string" then
    return {}
  end
  if not gcIndex then
    gcScan(GC_QUERY_NAMES)
  end
  if not gcScanned[name] then
    gcScan({name})
  end
  return gcIndex[name] or {}
end

local function gcReset()
  gcIndex, gcScanned = nil, nil
end

-- Packaging of number and Vector3 constants uses string.pack/string.unpack.
-- Luau builds without them get a buffer-backed stand-in covering exactly the
-- formats this script emits: "<d", "<f", "<ff" and the matching "<I4I4"/"<I4".
if type(string.pack) ~= "function" or type(string.unpack) ~= "function" then
  if type(buffer) ~= "table" then
    error("IR: no string.pack and no buffer - number/vector constants cannot be packed", 0)
  end
  local function packed(size, fill, a, b)
    local blob = buffer.create(size)
    fill(blob, a, b)
    return buffer.tostring(blob)
  end
  string.pack = function(fmt, a, b)
    if fmt == "<d" then
      return packed(8, function(blob, v) buffer.writef64(blob, 0, v) end, a)
    elseif fmt == "<f" then
      return packed(4, function(blob, v) buffer.writef32(blob, 0, v) end, a)
    elseif fmt == "<ff" then
      return packed(8, function(blob, x, y)
        buffer.writef32(blob, 0, x)
        buffer.writef32(blob, 4, y)
      end, a, b)
    end
    error("IR: string.pack fallback does not support " .. tostring(fmt), 0)
  end
  string.unpack = function(fmt, data)
    local blob = buffer.fromstring(data)
    if fmt == "<I4I4" then
      return buffer.readu32(blob, 0), buffer.readu32(blob, 4)
    elseif fmt == "<I4" then
      return buffer.readu32(blob, 0)
    end
    error("IR: string.unpack fallback does not support " .. tostring(fmt), 0)
  end
end

local XOR_KEY = "\x5B\xA3\x1F\xC7\x42\x9E\x6D\x38\xE1\x0A\x74\xB2\x55\xCC\x81\x2F"
local function xorDecode(encoded)
  local chars,keyLen = {},#XOR_KEY
  for i = 1,#encoded do
    chars[i] = string.char(bit32.bxor(string.byte(encoded,i),string.byte(XOR_KEY,(i - 1) % keyLen + 1)))
  end
  return table.concat(chars)
end
local log = print
local warnLog =(warn ~= nil) and warn or print
local note = function()
end
local ir = {}
local fail = function(message)
  assert(false,tostring(message))
end
-- Matcha returns 0 for an unmapped address instead of raising, and these two
-- run hundreds of thousands of times while the VM is scanned, so on such a
-- host the pcall is pure overhead.  Probed once; a host that raises keeps it.
local READS_SAFE = not not select(1, pcall(memory_read, "uintptr_t", 0))
local function rq(addr)
  if READS_SAFE then
    return memory_read("uintptr_t", addr) or 0
  end
  local ok,value = pcall(memory_read,"uintptr_t",addr)
  return ok and value or 0
end
local function ri(addr)
  if READS_SAFE then
    return memory_read("int32_t", addr) or 0
  end
  local ok,value = pcall(memory_read,"int32_t",addr)
  return ok and value or 0
end
local function u32(value)
  local unsigned = ri(value)
  if unsigned < 0 then
    unsigned = unsigned + 4294967296
  end
  return unsigned
end
local function i32(value)
  value = value % 4294967296
  if value > 2147483647 then
    value = value - 4294967296
  end
  return value
end
local function rstr(ptr)
  if not ptr or ptr < 0x10000 or ptr > 0x7fffffffffff then
    return ""
  end
  local len = ri(ptr + 0x14)
  if len <= 0 or len > 300 then
    return ""
  end
  if READS_SAFE then
    local text = memory_read("string",ptr + 0x18,len)
    return type(text) == "string" and text or ""
  end
  local ok,text = pcall(memory_read,"string",ptr + 0x18,len)
  return ok and type(text) == "string" and text or ""
end
local function ktag(entry)
  return u32(entry + 0xC) % 256
end
ir.rq,ir.ri,ir.u32,ir.rstr,ir.ktag,ir.gcReset = rq,ri,u32,rstr,ktag,gcReset
local OFF_CODE,OFF_K,OFF_SIZECODE,OFF_SIZEK = 0x70,0x78,0xA8,0xAC
ir.MAXSTACK = 0x7
ir.NUMPARAMS = 0x5
ir.RAISE_MAXSTACK = 48
ir.OP = {GETIMPORT = 0x69, LOADK = 0x92, LOADN = 0x4F, LOADB = 0xB7, LOADNIL = 0x4E, GETTABLEKS = 0xA0,
  SETTABLEKS = 0x30, NAMECALL = 0x5A, CALL = 0x7E, RETURN = 0xCE, FASTCALL1 = 0x15, JUMPIF = 0xC5,
  JUMPIFNOT = 0xAE, JUMP = 0xA1, JUMPIFEQ = 0x09, JUMPIFNOTEQ = 0xCD, JUMPIFLT = 0x3D, JUMPIFLE = 0x5B,
  JUMPIFNOTLT = 0x58, JUMPIFNOTLE = 0xAC, MOVE = 0x84, CONCAT = 0x7B, ADD = 0x47, SUB = 0x72, MUL = 0x16,
  DIV = 0xDE, MINUS = 0xAF, MODK = 0x23, POWK = 0x66, IDIVK = 0x0A, GETTABLE = 0xE0, SETTABLE = 0xA9,
  NEWTABLE = 0xA5, SETLIST = 0xE3, FORNPREP = 0xE8, FORNLOOP = 0x29, JUMPBACK = 0x0D, FORGPREP = 0xD0,
  FORGPREP_NEXT = 0x9E, FORGPREP_INEXT = 0xBA, FORGLOOP = 0x4C, LENGTH = 0x32}
ir.OP_REF = {JUMPIFEQ = 0x09, JUMPIFNOTEQ = 0xCD, JUMPIFLT = 0x3D, JUMPXEQKNIL = 0x7A, JUMPXEQKB = 0x1C,
  JUMPXEQKN = 0xC0, JUMPXEQKS = 0xD8, ORK = 0xC4, FASTCALL2K = 0x64, FORGPREP_INEXT = 0xBA, FORGLOOP = 0x4C,
  GETUPVAL = 0x61, MULK = 0x86, DIVK = 0x39, SUBRK = 0x31, CALL_FC = 0xA7}
local OPS_AUX = {GETIMPORT = true, GETTABLEKS = true, SETTABLEKS = true, NAMECALL = true, CALL = true,
  JUMPIFEQ = true, JUMPIFNOTEQ = true, JUMPIFLT = true, JUMPIFLE = true, JUMPIFNOTLT = true,
  JUMPIFNOTLE = true, NEWTABLE = true, SETLIST = true, FORGLOOP = true}
local OPS_CMP_JUMP = {JUMPIFEQ = true, JUMPIFNOTEQ = true, JUMPIFLT = true, JUMPIFLE = true,
  JUMPIFNOTLT = true, JUMPIFNOTLE = true}
local OPS_K_BINOP = {MODK = true,POWK = true,IDIVK = true}
local OPS_FORPREP = {FORGPREP = true,FORGPREP_NEXT = true,FORGPREP_INEXT = true}
local function matchOpWord(path,auxWord,readK)
  local partCount = math.floor(auxWord / 1073741824)
  if partCount ~= #path or partCount < 1 or partCount > 3 then
    return false
  end
  local parts = {math.floor(auxWord / 1048576) % 1024,math.floor(auxWord / 1024) % 1024,auxWord % 1024}
  for i = 1,partCount do
    if readK(parts[i]) ~= path[i] then
      return false
    end
  end
  return true
end
local OPCODE_NAME = {}
for opName,opcode in pairs(ir.OP) do
  if opcode then
    OPCODE_NAME[opcode] = opName
  end
end
local function remapKIndices(words,kSlotMap)
  local out = {}
  for i = 1,#words do
    out[i] = words[i]
  end
  local pc = 1
  while pc <= #out do
    local word = out[pc];
    local opcode = word % 256;
    local opName = OPCODE_NAME[opcode]
    assert(opName,string.format("remapK: unknown opcode 0x%X at word %d (Roblox updated / opcode shuffle?)",opcode,pc - 1))
    if opName == "GETIMPORT" or opName == "LOADK" then
      local kIndex = math.floor(word / 65536) % 65536
      local mapped = kSlotMap[kIndex];
      assert(mapped,opName .. " at word " ..(pc - 1) .. " reads k" .. kIndex .. ", but no constant #" .. kIndex .. " was supplied")
      out[pc] =(word % 65536) + mapped * 65536
    elseif OPS_K_BINOP[opName] then
      local kIndex = math.floor(word / 16777216) % 256
      local mapped = kSlotMap[kIndex];
      assert(mapped,opName .. " at word " ..(pc - 1) .. " reads k" .. kIndex .. ", but no constant #" .. kIndex .. " was supplied")
      out[pc] =(word % 16777216) + mapped * 16777216
    end
    if OPS_AUX[opName] then
      if opName == "GETTABLEKS" or opName == "SETTABLEKS" or opName == "NAMECALL" then
        local auxK = out[pc + 1];
        local key = kSlotMap[auxK]
        assert(key,opName .. " key aux at word " .. pc .. " reads k" .. auxK .. ", but no constant #" .. auxK .. " was supplied")
        out[pc + 1] = key
      end
      pc = pc + 2
    else
      pc = pc + 1
    end
  end
  return out
end

-- ==========================================================================
-- bytecode helpers: register analysis, assembler, opcode tables
-- ==========================================================================
ir.remapKIndices = remapKIndices function ir.maxRegister(words)
  local maxReg,multret = 0,false
  local function touch(reg)
    if reg > maxReg then
      maxReg = reg
    end
  end
  local pc = 1
  while pc <= #words do
    local word = words[pc];
    local opcode = word % 256;
    local opName = OPCODE_NAME[opcode]
    local a = math.floor(word / 256) % 256
    local b = math.floor(word / 65536) % 256
    local c = math.floor(word / 16777216) % 256
    local bc = math.floor(word / 65536) % 65536
    if opName == "GETIMPORT" or opName == "LOADK" or opName == "LOADN" or opName == "LOADB" or opName == "LOADNIL" or opName == "JUMPIF" or opName == "JUMPIFNOT" or opName == "JUMP" then
      touch(a)
    elseif opName == "RETURN" then
      touch(a);
      if bc >= 2 then
        touch(a +(bc - 2))
      end
    elseif opName == "GETTABLEKS" or opName == "SETTABLEKS" then
      touch(a);
      touch(b)
    elseif opName == "NAMECALL" then
      touch(a);
      touch(a + 1);
      touch(b)
    elseif opName == "CALL" then
      touch(a)
      if b > 0 then
        touch(a +(b - 1))
      else
        multret = true
      end
      if c > 0 then
        touch(a +(c - 1))
      else
        multret = true
      end
    elseif OPS_CMP_JUMP[opName] then
      touch(a);
      local aux = words[pc + 1] or 0;
      if aux < 256 then
        touch(aux)
      end
    elseif opName == "MOVE" then
      touch(a);
      touch(b)
    elseif opName == "NEWTABLE" then
      touch(a)
    elseif opName == "FORNPREP" or opName == "FORNLOOP" or OPS_FORPREP[opName] then
      touch(a);
      touch(a + 2)
    elseif opName == "FORGLOOP" then
      touch(a);
      touch(a + 2 + math.max((words[pc + 1] or 0) % 256,2))
    elseif opName == "LENGTH" then
      touch(a);
      touch(b)
    elseif opName == "SETLIST" then
      touch(a);
      touch(b);
      if c > 0 then
        touch(b + c - 2)
      else
        multret = true
      end
    elseif opName == "CONCAT" then
      touch(a);
      touch(b);
      touch(c)
    elseif opName == "ADD" or opName == "SUB" or opName == "MUL" or opName == "DIV" then
      touch(a);
      touch(b);
      touch(c)
    elseif opName == "MINUS" then
      touch(a);
      touch(b)
    elseif opName == "GETTABLE" then
      touch(a);
      touch(b);
      touch(c)
    elseif opName == "SETTABLE" then
      touch(a);
      touch(b);
      touch(c)
    elseif OPS_K_BINOP[opName] then
      touch(a);
      touch(b)
    end
    pc = pc +(OPS_AUX[opName] and 2 or 1)
  end
  return maxReg,multret
end
function ir.safeKSlots(kPtr,sizek,count,skip)
  local slots = {}
  for i = 0,sizek - 1 do
    local entry = kPtr + i * 16
    if entry ~= skip and ktag(entry) < 5 then
      slots[#slots + 1] = i
      if #slots >= count then
        break
      end
    end
  end
  return slots
end
function ir.asm(instructions)
  local labels,ops,pc = {},{},0
  for _,ins in ipairs(instructions) do
    if ins[1] == "LABEL" then
      assert(ins[2],"LABEL needs a name");
      labels[ins[2]] = pc
    else
      assert(ir.OP[ins[1]],"unknown op " .. tostring(ins[1]))
      ops[#ops + 1] = {ins = ins,at = pc}
      pc = pc +(OPS_AUX[ins[1]] and 2 or 1)
    end
  end
  local words = {}
  for _,entry in ipairs(ops) do
    local ins = entry.ins;
    local opName,a = ins[1],ins[2] or 0
    local opcode = ir.OP[opName]
    local word
    assert(a >= 0 and a < 256,opName .. " A out of range: " .. a)
    if OPS_CMP_JUMP[opName] or opName == "FORGLOOP" then
      local d = ins[3] or 0
      if type(d) == "string" then
        local labelPc = labels[d];
        assert(labelPc,opName .. " refs unknown label '" .. d .. "'")
        d = labelPc -(entry.at + 1)
      end
      assert(d >= - 32768 and d < 32768,opName .. " D out of range: " .. tostring(d))
      word = opcode + a * 0x100 +(d % 65536) * 0x10000
    elseif opName == "GETTABLEKS" or opName == "SETTABLEKS" or opName == "CALL" or opName == "NAMECALL" or opName == "LOADB" or opName == "MOVE" or opName == "CONCAT" or opName == "ADD" or opName == "SUB" or opName == "MUL" or opName == "DIV" or opName == "MINUS" or opName == "GETTABLE" or opName == "SETTABLE" or opName == "NEWTABLE" or opName == "SETLIST" or opName == "LENGTH" or OPS_K_BINOP[opName] then
      local b,c = ins[3] or 0,ins[4] or 0
      assert(b >= 0 and b < 256 and c >= 0 and c < 256,opName .. " B/C out of range: " .. b .. "/" .. c)
      word = opcode + a * 0x100 + b * 0x10000 + c * 0x1000000
    else
      local offset = ins[3] or 0
      if type(offset) == "string" then
        local labelPc = labels[offset];
        assert(labelPc,opName .. " refs unknown label '" .. offset .. "'")
        assert(not OPS_AUX[opName],opName .. " label offset only verified for 1-word jumps (JUMPIF) and 2-word compare jumps (ADJUMP2)")
        offset = labelPc -(entry.at + 1)
      end
      assert(offset >= - 32768 and offset < 65536,opName .. " D out of range: " .. tostring(offset))
      word = opcode + a * 0x100 +(offset % 65536) * 0x10000
    end
    words[#words + 1] = word
    if OPS_CMP_JUMP[opName] or opName == "FORGLOOP" then
      words[#words + 1] = ins[4] or 0
    elseif OPS_AUX[opName] then
      words[#words + 1] = ins[5] or 0
    end
  end
  return words
end
ir._runToken = "load" .. tostring(os.clock())

-- ==========================================================================
-- game-session identity, used as the cache key
-- ==========================================================================
local function sessionKey()
  local okJob,jobId = pcall(function()
    return game.JobId
  end)
  local okAddr,address = pcall(function()
    return game.Address
  end)
  local hasJob = okJob and type(jobId) == "string" and jobId ~= ""
  local hasAddr = okAddr and type(address) == "number" and address ~= 0
  if not hasJob and not hasAddr then
    return nil
  end
  return(hasJob and jobId or "?") .. "@" ..(hasAddr and string.format("%X",address) or "?")
end
ir.sessionKey = sessionKey
local function isPtrTagged(ptr,tag)
  if not ptr or ptr < 0x10000 or ptr > 0x7fffffffffff then
    return false
  end
  if tag and tag >= 5 then
    return math.floor(u32(ptr) / 256) % 256 == tag
  end
  return true
end

-- ==========================================================================
-- string harvesting: locate already-interned strings in the live VM
-- ==========================================================================
function ir.cache()
  local key = sessionKey() or("run:" .. ir._runToken)
  local cache = _G.__irx_c
  if not cache or cache.session ~= key then
    cache = {session = key,imports = {},strings = {},swept = false}
    _G.__irx_c = cache
  end
  return cache
end
function ir.clearCache()
  _G.__irx_c = nil
  if ir.gcReset then
    ir.gcReset()
  end
end
local function findStringInProto(proto,target)
  if not proto or proto < 0x10000 then
    return
  end
  local kPtr = rq(proto + OFF_CODE);
  local sizek = ri(proto + OFF_SIZECODE)
  if kPtr < 0x10000 or sizek <= 0 or sizek >= 400 then
    return
  end
  for pc = 0,sizek - 1 do
    local entry = kPtr + pc * 16
    if ktag(entry) == 5 then
      local ptr = rq(entry)
      if isPtrTagged(ptr,5) and rstr(ptr) == target then
        return ptr
      end
    end
  end
end
function ir.harvestString(target,protos)
  local cache = ir.cache()
  local ptr = cache.strings[target]
  if ptr == false then
    return nil -- known miss: the search below is expensive and cannot succeed
  end
  if ptr and isPtrTagged(ptr,5) and rstr(ptr) == target then
    return ptr
  end
  cache.strings[target] = nil
  for _,proto in ipairs(protos or {}) do
    ptr = findStringInProto(proto,target);
    if ptr then
      break
    end
  end
  if not ptr then
    local carrier = ir.carrierProto()
    if carrier then
      ptr = findStringInProto(carrier,target)
    end
  end
  if not ptr then
    if not cache.vmStringsBuilt then
      ir.buildVmStrings()
    end
    local vmStrings = cache.vmStrings
    if vmStrings then
      local cached = vmStrings[target]
      if cached and isPtrTagged(cached,5) and rstr(cached) == target then
        ptr = cached
      elseif cached then
        vmStrings[target] = nil
      end
    end
  end
  if not ptr then
    local strt = ir.loadStrt()
    if strt then
      local cached = strt[target]
      if cached and isPtrTagged(cached,5) and rstr(cached) == target then
        ptr = cached
      end
    end
  end
  if not ptr then
    ptr = ir.globalKeyString(target)
  end
  if not ptr then
    ptr = ir.scanSameVM(target,{"Update","Create"},400)
  end
  if ptr then
    cache.strings[target] = ptr
  else
    cache.strings[target] = false
  end
  return ptr
end
function ir.loadStrt()
  return nil
end
function ir.buildVmStrings(opts)
  opts = opts or {}
  local cache = ir.cache()
  if cache.vmStringsBuilt and not opts.force then
    return cache.vmStrings,(cache.vmStringsStat or {}).protos,(cache.vmStringsStat or {}).strings
  end
  if not ir.globalsTable() then
    return cache.vmStrings
  end
  cache.vmStrings = cache.vmStrings or {}
  local strings = cache.vmStrings
  local seen,protoCount,stringCount = {},0,0
  local cap = opts.cap or 1500
  local function scanProto(proto)
    if proto < 0x10000 or seen[proto] then
      return
    end
    seen[proto] = true
    local kPtr = rq(proto + OFF_CODE);
    local sizek = ri(proto + OFF_SIZECODE)
    if kPtr < 0x10000 or sizek <= 0 or sizek >= 500 then
      return
    end
    protoCount = protoCount + 1
    for pc = 0,sizek - 1 do
      local entry = kPtr + pc * 16
      if ktag(entry) == 5 then
        local ptr = rq(entry)
        if isPtrTagged(ptr,5) then
          local text = rstr(ptr)
          if type(text) == "string" and #text > 0 and strings[text] == nil then
            strings[text] = ptr;
            stringCount = stringCount + 1
          end
        end
      end
    end
  end
  for _,query in ipairs(opts.queries or {"new"}) do
    if protoCount >= cap then
      break
    end
    for _,object in ipairs(getgc(query)) do
      if protoCount >= cap then
        break
      end
      if object.vtt == 7 and object.addr then
        local closure = rq(object.addr)
        if ir.sameVM(closure) then
          scanProto(rq(closure + 0x18))
        end
      end
    end
  end
  local chainCount = 0
  if opts.expandChains ~= false then
    local globals = ir.globalsTable()
    local globalsHi = globals and math.floor(globals / 4294967296)
    if globalsHi then
      local chainCap = opts.chainCap or 40000
      local ptrs = {}
      for _,ptr in pairs(strings) do
        ptrs[#ptrs + 1] = ptr
      end
      for _,ptr in ipairs(ptrs) do
        local nextPtr = rq(ptr + 0x8);
        local depth = 0
        while nextPtr > 0x10000 and math.floor(nextPtr / 4294967296) == globalsHi and math.floor(u32(nextPtr) / 256) % 256 == 5 and depth < 128 do
          if stringCount >= chainCap then
            break
          end
          local text = rstr(nextPtr)
          if type(text) == "string" and #text > 0 and strings[text] == nil then
            strings[text] = nextPtr;
            stringCount = stringCount + 1;
            chainCount = chainCount + 1
          end
          nextPtr = rq(nextPtr + 0x8);
          depth = depth + 1
        end
        if stringCount >= chainCap then
          break
        end
      end
    end
  end
  cache.vmStringsBuilt = true cache.vmStringsStat = {protos = protoCount, strings = stringCount,
    chain = chainCount}
  return strings,protoCount,stringCount
end
local function harvestImportsFromProto(proto,cache)
  local kPtr = rq(proto + OFF_CODE);
  local sizek = ri(proto + OFF_SIZECODE);
  local code = rq(proto + OFF_K);
  local sizecode = ri(proto + OFF_SIZEK)
  if kPtr < 0x10000 or code < 0x10000 or sizek <= 0 or sizek >= 400 or sizecode <= 1 or sizecode > 100000 then
    return
  end
  local function kStringAt(pc)
    if pc < 0 or pc >= sizek then
      return nil
    end
    local entry = kPtr + pc * 16
    if ktag(entry) == 5 then
      return rstr(rq(entry))
    end
    return nil
  end
  for kIndex = 0,sizecode - 2 do
    local word = u32(code + kIndex * 4)
    if word % 256 == ir.OP.GETIMPORT then
      local a = math.floor(word / 65536) % 65536;
      local aux = u32(code +(kIndex + 1) * 4)
      local partCount = math.floor(aux / 1073741824)
      if a < sizek and partCount >= 1 and partCount <= 3 then
        local parts = {math.floor(aux / 1048576) % 1024,math.floor(aux / 1024) % 1024,aux % 1024}
        local segments = {}
        local complete = true
        for i = 1,partCount do
          local part = kStringAt(parts[i])
          if not part or part == "" then
            complete = false break
          end
          segments[i] = part
        end
        if complete then
          local path = table.concat(segments,".")
          if not cache.imports[path] then
            local entry = kPtr + a * 16
            local value = rq(entry)
            local tag = ri(entry + 0xC)
            if value >= 0x10000 and value <= 0x7fffffffffff and(tag % 256 ~= 7 or isPtrTagged(value,7)) then
              cache.imports[path] = {value,tag}
            end
          end
        end
      end
    end
  end
end
local SWEEP_QUERIES = {"Update","Character","Player","Frame","new"}
ir._runSeen,ir._runSwept = {},false
local function sweepGCImports(cache,seen,limit)
  limit = limit or 300
  local count = 0
  for _,query in ipairs(SWEEP_QUERIES) do
    if count >= limit then
      break
    end
    for _,object in ipairs(getgc(query)) do
      if count >= limit then
        break
      end
      if object.vtt == 7 and object.addr then
        local closure = rq(object.addr)
        local proto = rq(closure + 0x18)
        if proto >= 0x10000 and not seen[proto] and ir.sameVM(closure) then
          seen[proto] = true harvestImportsFromProto(proto,cache)
          count = count + 1
        end
      end
    end
  end
  if seen == ir._runSeen then
    ir._runSwept = true
  end
  return count
end
local OFF_CLOSURE_ENV,OFF_TABLE_META,OFF_PROTO,NODE_STRIDE = 0x10,0x10,0x18,32
local function tableFindField(tbl,field,depth)
  if not isPtrTagged(tbl,6) then
    return
  end
  local capacity = 2 ^(math.floor(u32(tbl + 4) / 16777216) % 256)
  local nodes = rq(tbl + OFF_PROTO)
  if nodes >= 0x10000 and capacity <= 65536 then
    for i = 0,capacity - 1 do
      local node = nodes + i * NODE_STRIDE
      if u32(node + 0x1C) % 16 == 5 and rstr(rq(node + 0x10)) == field then
        return rq(node),u32(node + 0xC)
      end
    end
  end
  if(depth or 0) < 3 then
    local meta = rq(tbl + OFF_TABLE_META)
    if isPtrTagged(meta,6) then
      local value,tag = tableFindField(meta,"__index",3)
      if value and tag % 256 == 6 then
        return tableFindField(value,field,(depth or 0) + 1)
      end
    end
  end
end

-- ==========================================================================
-- reachability of the global table (which k-slots can be borrowed)
-- ==========================================================================
function ir.globalsReachable()
  local cache = ir.cache()
  if cache.reach then
    return cache.reach
  end
  local reachable = {}
  local globals = ir.globalsTable()
  local budget = 6000
  local function walk(tbl,deep)
    if not isPtrTagged(tbl,6) then
      return
    end
    local capacity = 2 ^(math.floor(u32(tbl + 4) / 16777216) % 256)
    local nodes = rq(tbl + 0x18)
    if nodes < 0x10000 or capacity >(deep and 1024 or 128) or capacity > budget then
      return
    end
    budget = budget - capacity
    for i = 0,capacity - 1 do
      local node = nodes + i * 32
      local keyTag = u32(node + 0x1C) % 16
      if keyTag >= 5 then
        local keyPtr = rq(node + 0x10)
        if keyPtr > 0x10000 then
          reachable[keyPtr] = true
        end
      end
      local valueTag = u32(node + 0xC) % 256
      if valueTag >= 5 then
        local valuePtr = rq(node)
        if valuePtr > 0x10000 then
          reachable[valuePtr] = true
          if deep and valueTag == 6 then
            walk(valuePtr,false)
          end
        end
      end
    end
  end
  if globals then
    walk(globals,true)
  end
  cache.reach = reachable
  return reachable
end
function ir.borrowableKSlots(kPtr,sizek,count,skip)
  local slots,reachable = {},nil
  for i = 0,sizek - 1 do
    local entry = kPtr + i * 16
    if entry ~= skip and ktag(entry) < 5 then
      slots[#slots + 1] = i;
      if #slots >= count then
        return slots
      end
    end
  end
  reachable = ir.globalsReachable()
  for i = 0,sizek - 1 do
    local entry = kPtr + i * 16
    if entry ~= skip and ktag(entry) >= 5 and reachable[rq(entry)] then
      slots[#slots + 1] = i;
      if #slots >= count then
        return slots
      end
    end
  end
  return slots
end
function ir.globalsEnv()
  local cache = ir.cache()
  if cache.env and isPtrTagged(cache.env,6) then
    return cache.env
  end
  local closure = ir._envClosure or ir.findCameraAnchor() or ir.findDefaultCarrier()
  if not closure or closure < 0x10000 then
    return
  end
  local env = rq(closure + OFF_CLOSURE_ENV)
  if isPtrTagged(env,6) then
    cache.env = env
    return env
  end
end
function ir.globalsTable()
  local cache = ir.cache()
  if cache.gt and isPtrTagged(cache.gt,6) then
    return cache.gt
  end
  local env = ir.globalsEnv()
  if not env then
    return
  end
  local envTable = env
  local meta = rq(env + OFF_TABLE_META)
  if isPtrTagged(meta,6) then
    local value,tag = tableFindField(meta,"__index",3)
    if value and tag % 256 == 6 then
      envTable = value
    end
  end
  cache.gt = envTable
  return envTable
end
function ir.sameVM(closure)
  if not isPtrTagged(closure,7) then
    return false
  end
  local globals = ir.globalsTable()
  if not globals then
    return false
  end
  local env = rq(closure + OFF_CLOSURE_ENV)
  if not isPtrTagged(env,6) then
    return false
  end
  local cache = ir.cache()
  cache.vm = cache.vm or {}
  local cached = cache.vm[env]
  if cached ~= nil then
    return cached
  end
  local same =(env == globals)
  if not same then
    local meta = rq(env + OFF_TABLE_META)
    if isPtrTagged(meta,6) then
      local index = tableFindField(meta,"__index",3)
      same =(index == globals)
    end
  end
  cache.vm[env] = same
  return same
end
function ir.carrierProto()
  local cache = ir.cache()
  if cache.carrierProto and isPtrTagged(cache.carrierProto,0x0E) then
    return cache.carrierProto
  end
  local closure = ir._envClosure or ir.findDefaultCarrier()
  if not closure or closure < 0x10000 then
    return
  end
  local proto = rq(closure + 0x18)
  if isPtrTagged(proto,0x0E) then
    cache.carrierProto = proto
    return proto
  end
end
function ir.globalKeyString(target)
  local cache = ir.cache()
  local index = cache.globalKeyIndex
  if not index then
    index = {}
    local globals = ir.globalsTable()
    local capacity = globals and 2 ^(math.floor(u32(globals + 4) / 16777216) % 256)
    local nodes = globals and rq(globals + OFF_PROTO)
    if nodes and nodes >= 0x10000 and capacity and capacity <= 65536 then
      for i = 0,capacity - 1 do
        local node = nodes + i * NODE_STRIDE
        if u32(node + 0x1C) % 16 == 5 then
          local keyPtr = rq(node + 0x10)
          if isPtrTagged(keyPtr,5) then
            local text = rstr(keyPtr)
            if text ~= "" and index[text] == nil then
              index[text] = keyPtr
            end
          end
        end
      end
    end
    cache.globalKeyIndex = index
  end
  return index[target]
end
function ir.scanSameVM(target,queries,limit)
  limit = limit or 400
  local seen,count = {},0
  for _,query in ipairs(queries) do
    for _,object in ipairs(getgc(query)) do
      if count >= limit then
        return
      end
      if object.vtt == 7 and object.addr then
        local closure = rq(object.addr)
        local proto = rq(closure + 0x18)
        if proto >= 0x10000 and not seen[proto] and ir.sameVM(closure) then
          seen[proto] = true;
          count = count + 1
          local ptr = findStringInProto(proto,target)
          if ptr then
            return ptr
          end
        end
      end
    end
  end
end
function ir.harvestGlobal(path)
  local tbl = ir.globalsEnv()
  if not tbl then
    return
  end
  local value,tag
  for part in string.gmatch(path,"[^%.]+") do
    if value then
      if tag % 256 ~= 6 then
        return
      end
      tbl = value
    end
    value,tag = tableFindField(tbl,part)
    if not value then
      return
    end
  end
  if value and value >= 0x10000 and value <= 0x7fffffffffff then
    return value,tag
  end
end
function ir.harvestImport(path,protos)
  local cache = ir.cache()
  local function cached()
    local entry = cache.imports[path]
    if entry and entry[1] >= 0x10000 and(entry[2] % 256 ~= 7 or isPtrTagged(entry[1],7)) then
      return entry
    end
    cache.imports[path] = nil
  end
  local value,tag = ir.harvestGlobal(path)
  if value then
    cache.imports[path] = {value,tag}
    return value,tag
  end
  local entry = cached()
  if entry then
    return entry[1],entry[2]
  end
  for _,proto in ipairs(protos or {}) do
    if proto and proto >= 0x10000 and not ir._runSeen[proto] then
      ir._runSeen[proto] = true harvestImportsFromProto(proto,cache)
    end
  end
  entry = cached()
  if entry then
    return entry[1],entry[2]
  end
  if not ir._runSwept then
    sweepGCImports(cache,ir._runSeen)
  end
  entry = cached()
  if entry then
    return entry[1],entry[2]
  end
  return nil
end

-- ==========================================================================
-- carrier discovery: find a dead closure whose proto we can hijack
-- ==========================================================================
local OFF_CODEENTRY = 0x88 function ir.checkProto(closure,label)
  local function bad(why)
    fail(label .. ": " .. why .. " (Roblox updated? re-derive offsets/opcodes)")
  end
  if not closure or closure < 0x10000 then
    bad("no closure")
  end
  if math.floor(u32(closure) / 256) % 256 ~= 7 then
    bad("closure GC tag is not 7")
  end
  local proto = rq(closure + 0x18)
  if proto < 0x10000 then
    bad("closure+0x18 is not a proto ptr")
  end
  if math.floor(u32(proto) / 256) % 256 ~= 0x0E then
    bad("proto GC tag is not 0x0E")
  end
  local code,kPtr = rq(proto + OFF_K),rq(proto + OFF_CODE)
  local sizecode,sizek = ri(proto + OFF_SIZEK),ri(proto + OFF_SIZECODE)
  if code < 0x10000 or rq(proto + OFF_CODEENTRY) ~= code then
    bad("codeentry != code")
  end
  if sizecode < 1 or sizecode > 100000 then
    bad("sizecode " .. sizecode)
  end
  if sizek < 0 or sizek > 100000 or(sizek > 0 and kPtr < 0x10000) then
    bad("sizek " .. sizek)
  end
  if u32(code +(sizecode - 1) * 4) % 256 ~= ir.OP.RETURN then
    bad("last word is not RETURN 0x" .. string.format("%X",ir.OP.RETURN))
  end
  return proto,code,kPtr,sizecode,sizek
end
ir.DEFAULT_CARRIER = {func = "Create",uniq = "DynamicThumbstickFrame",sizep = 9}
ir.FALLBACK_CARRIERS = {{func = "Update",uniq = "vehicleCameraCore",minCode = 120}}
local function hasRunMarker(proto)
  local code,sizecode = rq(proto + OFF_K),ri(proto + OFF_SIZEK)
  for i = 0,sizecode - 2 do
    if u32(code + i * 4) % 256 == ir.OP.CALL and u32(code +(i + 1) * 4) == 0xFFFFFFFF then
      return true,i
    end
  end
  return false
end
ir.hasRunMarker = hasRunMarker function ir.lastCallWord(words)
  local lastCall,pc = nil,1
  while pc <= #words do
    local word = words[pc];
    local opName = OPCODE_NAME[word % 256]
    if not opName then
      return lastCall
    end
    if opName == "CALL" then
      lastCall = pc - 1
    end
    pc = pc +(OPS_AUX[opName] and 2 or 1)
  end
  return lastCall
end

-- ==========================================================================
-- injection bookkeeping: detect and undo an applied job
-- ==========================================================================
function ir.jobStillApplied(job)
  if not job or job.restored then
    return false
  end
  local slotApplied,codeApplied = false,false
  if job.slot and job.appliedSlotVal then
    local ok,current = pcall(function()
      return rq(job.slot)
    end)
    slotApplied = ok and current == job.appliedSlotVal and job.appliedSlotVal ~= job.slotOrig
  end
  if job.code and job.appliedCode0 then
    local ok,current = pcall(function()
      return u32(job.code)
    end)
    local original = job.snapCode and job.snapCode[0]
    codeApplied = ok and current == job.appliedCode0 and job.appliedCode0 ~= original
  end
  return slotApplied or codeApplied
end
ir.FIRE_TIMEOUT = 3
ir.FIRE_SETTLE = 1 function ir.awaitFireAndRestore(job,opts)
  opts = opts or {}
  if not job or type(job.restore) ~= "function" then
    return false,"no job to await"
  end
  local yield =(task and task.wait) and task.wait or wait
  if not yield then
    return false,"no task.wait/wait to yield - cannot await fire; job left applied (next run restores it)"
  end
  local timeout = opts.fireTimeout or ir.FIRE_TIMEOUT
  local start,fired = os.clock(),false
  -- The old signal is a bytecode side effect (the word after the tail CALL
  -- flipping to 0xFFFFFFFF) that is tied to one VM build.  The payload's own
  -- run-once guard sets a Workspace attribute before it does anything else, so
  -- that attribute says "the payload really started" even if it then errored
  -- before its tail call.  Both are polled.
  local function guardRan()
    if not job.guardKey or not job.guardRunId then
      return false
    end
    local ok,value = pcall(function()
      return game.Workspace:GetAttribute(job.guardKey)
    end)
    return ok and tonumber(value) == job.guardRunId
  end
  if job.fireAux then
    while os.clock() - start < timeout do
      if guardRan() or u32(job.fireAux) == 0xFFFFFFFF then
        fired = true break
      end
      yield()
    end
    if fired then
      for i = 1,(opts.fireSettle or ir.FIRE_SETTLE) do
        yield()
      end
    end
  else
    while os.clock() - start < math.min(timeout,0.5) do
      if guardRan() then
        fired = true break
      end
      yield()
    end
  end
  if _G.__irx_j ~= job then
    return false,"job is no longer the live job"
  end
  local ok,err = job.restore()
  if ok then
    _G.__irx_j = nil note(fired and "IR: payload fired - auto-restored" or("IR: fire timeout (" .. timeout .. "s) - restored anyway (trigger may not have run, or code had no tail CALL)"))
  else
    note("IR: auto-restore FAILED: " .. tostring(err) .. " - job left applied, restore by hand (_G.__irx_j.restore())")
  end
  return ok,err,fired
end
local function scanCarrierCandidates(spec)
  local candidate,bestK,ranCount = nil,- 1,0
  for _,object in ipairs(getgc(spec.func)) do
    if object.vtt == 7 and object.addr then
      local closure = rq(object.addr);
      local proto = rq(closure + 0x18)
      if proto > 0x10000 and proto < 0x7FF000000000 then
        local kPtr,sizek,sizep,sizecode = rq(proto + OFF_CODE),ri(proto + OFF_SIZECODE),ri(proto + 0xA4),ri(proto + OFF_SIZEK)
        if kPtr > 0x10000 and sizek > 0 and sizek < 400 and(not spec.sizep or sizep == spec.sizep) and(not spec.minCode or(sizecode and sizecode >= spec.minCode)) then
          local matches = false
          for pc = 0,sizek - 1 do
            local entry = kPtr + pc * 16
            if ktag(entry) == 5 and rstr(rq(entry)) == spec.uniq then
              matches = true break
            end
          end
          if matches and(not ir.sameVM or ir.sameVM(closure)) then
            if hasRunMarker(proto) then
              ranCount = ranCount + 1
            elseif sizecode and sizecode > bestK then
              candidate,bestK = closure,sizecode
            end
          end
        end
      end
    end
  end
  return candidate,ranCount
end
function ir.findDefaultCarrier()
  local cache = ir.cache()
  if cache.carrierClo and isPtrTagged(cache.carrierClo,7) then
    local live = _G.__irx_j and not _G.__irx_j.restored
    if live or not hasRunMarker(rq(cache.carrierClo + 0x18)) then
      return cache.carrierClo
    end
    note("IR: cached carrier now has a has-run marker (it executed) - dropping it and searching again")
    cache.carrierClo = nil
  end
  if ir._findingCarrier then
    return
  end
  ir._findingCarrier = true
  local specs = {ir.DEFAULT_CARRIER}
  for _,spec in ipairs(ir.FALLBACK_CARRIERS or {}) do
    specs[#specs + 1] = spec
  end
  local found,usedSpec,ranCount = nil,nil,0
  local ok,err = pcall(function()
    for _,spec in ipairs(specs) do
      local candidate,ran = scanCarrierCandidates(spec)
      ranCount = ranCount +(ran or 0)
      if candidate then
        found,usedSpec = candidate,spec
        return
      end
    end
  end)
  ir._findingCarrier = nil assert(ok,"findDefaultCarrier: " .. tostring(err))
  if not found then
    if ranCount > 0 then
      note("IR: carrier candidate(s) found but all HAVE RUN (has-run marker set) - refusing them; restore any applied job, or pass opts.carrier")
    else
      note("IR: no dead carrier found (tried DynamicThumbstick.Create + " .. #(ir.FALLBACK_CARRIERS or {}) .. " fallback(s)). This game may use a custom camera/controls - pass opts.carrier with a known dead closure")
    end
    return
  end
  if usedSpec ~= ir.DEFAULT_CARRIER then
    note("IR: default carrier (DynamicThumbstick.Create) not loaded - using fallback carrier " .. usedSpec.func .. " [" .. usedSpec.uniq .. "]")
  end
  if cache.carrierClo ~= found then
    cache.carrierProto = nil
  end
  cache.carrierClo = found
  return found
end
function ir.findCameraAnchor()
  local cache = ir.cache()
  if cache.cameraAnchor and isPtrTagged(cache.cameraAnchor,7) then
    return cache.cameraAnchor
  end
  local fallback
  for _,object in ipairs(getgc("Update")) do
    if object.vtt == 7 and object.addr then
      local closure = rq(object.addr);
      local proto = rq(closure + 0x18)
      if proto > 0x10000 and proto < 0x7FF000000000 then
        local kPtr,sizek = rq(proto + OFF_CODE),ri(proto + OFF_SIZECODE)
        if kPtr > 0x10000 and sizek > 0 and sizek < 400 then
          for pc = 0,sizek - 1 do
            local entry = kPtr + pc * 16
            if ktag(entry) == 5 and rstr(rq(entry)) == "lastUserPanCamera" then
              if hasRunMarker(proto) then
                cache.cameraAnchor = closure
                return closure
              end
              fallback = fallback or closure break
            end
          end
        end
      end
    end
  end
  return fallback
end
function ir.findRedirect(spec)
  local cache = ir.cache()
  local key = spec.func .. "|" .. tostring(spec.import) .. "|" .. tostring(spec.uniq) .. "|" .. tostring(spec.fastcallId)
  cache.redirects = cache.redirects or {}
  local memo = cache.redirects[key]
  if memo and isPtrTagged(memo.proto,0x0E) and rq(memo.proto + OFF_K) == memo.code and rq(memo.proto + OFF_CODE) == memo.kptr and ktag(memo.kptr + memo.importK * 16) == 7 then
    return {slot = memo.kptr + memo.importK * 16,code = memo.code,fcPcs = memo.fcPcs,proto = memo.proto}
  end
  local candidates = {}
  for _,object in ipairs(getgc(spec.func)) do
    if object.vtt == 7 and object.addr then
      local closure = rq(object.addr)
      local proto = rq(closure + 0x18)
      if proto > 0x10000 and proto < 0x7FF000000000 then
        local kPtr = rq(proto + OFF_CODE)
        local sizek = ri(proto + OFF_SIZECODE)
        local code = rq(proto + OFF_K)
        local sizecode = ri(proto + OFF_SIZEK)
        if kPtr > 0x10000 and sizek > 0 and sizek < 400 and code > 0x10000 and sizecode > 1 then
          local uniqMatch = true
          if spec.uniq then
            uniqMatch = false
            for pc = 0,sizek - 1 do
              local entry = kPtr + pc * 16
              if ktag(entry) == 5 and rstr(rq(entry)):sub(1,#spec.uniq) == spec.uniq then
                uniqMatch = true break
              end
            end
          end
          if uniqMatch and(not ir.sameVM or ir.sameVM(closure)) then
            candidates[#candidates + 1] = {clo = closure, proto = proto, kptr = kPtr, sizek = sizek,
              code = code, sizecode = sizecode}
          end
        end
      end
    end
  end
  assert(#candidates > 0,"redirect func not found: " .. spec.func)
  local chosen = candidates[1]
  if spec.preferRan then
    for _,candidate in ipairs(candidates) do
      if hasRunMarker(candidate.proto) then
        chosen = candidate break
      end
    end
  end
  ir.checkProto(chosen.clo,"redirect " .. spec.func)
  local pathParts = {}
  for part in string.gmatch(spec.import,"[^%.]+") do
    pathParts[#pathParts + 1] = part
  end
  local function kStringAt(kIndex)
    if kIndex < 0 or kIndex >= chosen.sizek then
      return "?"
    end
    local entry = chosen.kptr + kIndex * 16
    if ktag(entry) == 5 then
      return rstr(rq(entry))
    end
    return "?"
  end
  local importK;
  local importPcs = {}
  for pc = 0,chosen.sizecode - 2 do
    local word = u32(chosen.code + pc * 4)
    if word % 256 == ir.OP.GETIMPORT then
      local a = math.floor(word / 65536) % 65536;
      local aux = u32(chosen.code +(pc + 1) * 4)
      if matchOpWord(pathParts,aux,kStringAt) then
        importK = a
        importPcs[#importPcs + 1] = pc
      end
    end
  end
  assert(importK,"import not found in func: " .. spec.import .. " (if " .. spec.func .. " surely uses it, GETIMPORT is no longer 0x" .. string.format("%X",ir.OP.GETIMPORT) .. ")")
  local tag = ktag(chosen.kptr + importK * 16)
  assert(tag == 7,spec.import .. " k slot tag is " .. tag .. ", not a resolved function (safeenv off or wrong slot)")
  local fastcallPcs = {}
  if spec.fastcallId then
    local seen = {}
    for _,importPc in ipairs(importPcs) do
      for pc = importPc - 1,math.max(0,importPc - 4),- 1 do
        local word = u32(chosen.code + pc * 4)
        if word % 256 == ir.OP.FASTCALL1 and math.floor(word / 256) % 256 == spec.fastcallId and not seen[pc] then
          seen[pc] = true fastcallPcs[#fastcallPcs + 1] = pc break
        end
      end
    end
    assert(#fastcallPcs > 0,"fastcallId " .. spec.fastcallId .. " given but no FASTCALL1 found before any " .. spec.import .. " GETIMPORT")
  end
  cache.redirects[key] = {proto = chosen.proto,kptr = chosen.kptr,importK = importK,code = chosen.code,fcPcs = fastcallPcs}
  return {slot = chosen.kptr + importK * 16,code = chosen.code,fcPcs = fastcallPcs,proto = chosen.proto}
end
function ir.checkConstants(constants,protos)
  local missing = {}
  for _,constant in ipairs(constants or {}) do
    if constant.string then
      local ptr = ir.harvestString(constant.string,protos)
      if not ptr then
        missing[#missing + 1] = string.format("%q (string)",constant.string)
      end
    elseif constant.import then
      local found = ir.harvestImport(constant.import,protos)
      if not found then
        missing[#missing + 1] = constant.import .. " (import)"
      end
    end
  end
  return missing
end

-- ==========================================================================
-- injection: patch the carrier's proto in memory, then restore
-- ==========================================================================
function ir.execute(program)
  local previous = _G.__irx_j
  local session = sessionKey()
  if previous and not previous.restored and previous.session and session and previous.session ~= session then
    note("IR: dropping unrestored job from an old session (" .. previous.session .. "), its pointers are dead - not restoring")
    _G.__irx_j = nil previous = nil
  end
  if previous and not previous.restored then
    if ir.jobStillApplied(previous) then
      local ok,err = previous.restore()
      assert(ok,"auto-restore of the previously applied job failed before a new apply: " .. tostring(err) .. " - restore it by hand (_G.__irx_j.restore()) and retry")
      note("IR: auto-restored the previous job before applying the new one")
    else
      note("IR: previous job is no longer applied (already restored or stale pointers) - dropping it")
    end
    _G.__irx_j = nil previous = nil
  end
  ir._runSeen,ir._runSwept = {},false ir._runToken = "run" .. tostring(os.clock())
  local carrier = program.carrier or ir.findDefaultCarrier();
  assert(carrier and carrier ~= 0,"no carrier")
  ir._envClosure = carrier
  local proto,codePtr,kPtr,sizecode,sizek = ir.checkProto(carrier,"carrier")
  local code = program.code
  if type(code[1]) == "table" then
    code = ir.asm(code)
  end
  assert(#code <= sizecode,"code too big for carrier (" .. #code .. "/" .. sizecode .. ")")
  assert(#code >= 1 and code[#code] % 256 == ir.OP.RETURN,"assembled code must END in RETURN 0x" .. string.format("%X",ir.OP.RETURN) .. " (last word is 0x" .. string.format("%08X",(code[#code] or 0) % 4294967296) .. "); otherwise execution falls through into the carrier's leftover bytecode")
  local redirect = ir.findRedirect(program.redirect)
  assert(redirect.proto ~= proto,"redirect import lives in the CARRIER's own proto - pick a different carrier closure or a different redirect func")
  local constantSlots = {}
  for _,constant in ipairs(program.constants) do
    if constant.import then
      local value,tag = ir.harvestImport(constant.import,{proto,redirect.proto});
      assert(value,"import not found: " .. constant.import);
      constantSlots[_] = {value,tag}
    elseif constant.string then
      local ptr = ir.harvestString(constant.string,{proto,redirect.proto});
      assert(ptr,"string not interned live: " .. constant.string);
      constantSlots[_] = {ptr,5}
    elseif constant.raw then
      constantSlots[_] = {constant.raw,constant.tag or 7}
    elseif constant.number then
      assert(type(constant.number) == "number","number constant #" .. _ .. " is not a number")
      local lo,hi = string.unpack("<I4I4",string.pack("<d",constant.number))
      constantSlots[_] = {constant.number,3,lo,hi}
    elseif constant.vector then
      local x,y,z = constant.vector[1],constant.vector[2],constant.vector[3]
      local loXY,hiXY = string.unpack("<I4I4",string.pack("<ff",x,y))
      local loZ = string.unpack("<I4",string.pack("<f",z))
      constantSlots[_] = {string.format("(%s, %s, %s)",tostring(x),tostring(y),tostring(z)),4,loXY,hiXY,loZ}
    else
      fail("bad constant #" .. _)
    end
    if not constantSlots[_][3] then
      local bits = constantSlots[_][1]
      constantSlots[_][3] = bits % 4294967296
      constantSlots[_][4] = math.floor(bits / 4294967296)
    end
  end
  assert(#constantSlots <= sizek,"too many constants for carrier (" .. #constantSlots .. "/" .. sizek .. ")")
  local kSlots = program.kSlots
  if kSlots then
    assert(#kSlots == #constantSlots,"spec.kSlots must have exactly " .. #constantSlots .. " entries, got " .. #kSlots)
    for _,slot in ipairs(kSlots) do
      assert(slot >= 0 and slot < sizek,"kSlot " .. tostring(slot) .. " out of range 0.." ..(sizek - 1))
    end
  else
    kSlots = ir.borrowableKSlots(kPtr,sizek,#constantSlots,redirect.slot)
    assert(#kSlots >= #constantSlots,"carrier has only " .. #kSlots .. " borrowable k slots (GC-safe or reachable from globals) but " .. #constantSlots .. " constants are needed; pass spec.kSlots={...} or use a bigger carrier")
  end
  for _,slot in ipairs(kSlots) do
    assert(kPtr + slot * 16 ~= redirect.slot,"chosen carrier k slot " .. slot .. " overlaps the redirect slot")
  end
  local physicalIndex = {};
  for i = 1,#constantSlots do
    physicalIndex[i - 1] = kSlots[i]
  end
  code = ir.remapKIndices(code,physicalIndex)
  local maxReg,multret = ir.maxRegister(code)
  local regCount = maxReg + 1
  local paramCount = program.params and #program.params or 0
  if paramCount > 0 and ir.NUMPARAMS then
    local declaredParams = u32(proto + ir.NUMPARAMS) % 256
    assert(declaredParams >= paramCount,"code reads " .. paramCount .. " call argument(s) (" .. table.concat(program.params,", ") .. ") but the carrier only declares " .. declaredParams .. " parameter(s)")
  end
  local maxStack = ir.MAXSTACK and u32(proto + ir.MAXSTACK) % 256 or nil
  local stackRaise
  if maxStack and maxStack < regCount and program.raiseStack ~= false and ir.MAXSTACK == 0x7 then
    assert(regCount <= 255,"code needs " .. regCount .. " registers; the VM limit is 255")
    local newMaxStack = math.min(255,math.max(regCount,ir.RAISE_MAXSTACK or regCount))
    local stackWord = u32(proto + 4)
    stackRaise = {orig = stackWord, new =(stackWord % 16777216) + newMaxStack * 16777216, from = maxStack,
      to = newMaxStack}
  end
  if maxStack and not stackRaise then
    assert(maxStack >= regCount,"carrier maxstacksize " .. maxStack .. " < " .. regCount .. " registers needed by the code" ..(multret and " (plus MULTRET, may be more)" or ""))
  elseif not maxStack then
    note("IR WARN: code needs " .. regCount .. " registers" ..(multret and " + MULTRET" or "") .. ", but IR.MAXSTACK is unset so the carrier stack size can't be checked - verify the carrier is big enough by hand")
  end
  local snapCode = {};
  for i = 0,#code - 1 do
    snapCode[i] = u32(codePtr + i * 4)
  end
  local snapK = {};
  for i = 1,#constantSlots do
    local entry = kPtr + kSlots[i] * 16
    snapK[i] = {u32(entry),u32(entry + 4),u32(entry + 8),ri(entry + 0xC)}
  end
  local slotOrig = rq(redirect.slot);
  local fcOrig = {};
  for _,pc in ipairs(redirect.fcPcs) do
    fcOrig[pc] = u32(redirect.code + pc * 4)
  end
  local fcPatched = {};
  for _,pc in ipairs(redirect.fcPcs) do
    fcPatched[pc] = bit32.bor(bit32.band(fcOrig[pc],0xFFFF00FF),46 * 256)
  end
  local job = {session = session, code = codePtr, snapCode = snapCode, kptr = kPtr, physIdx = kSlots,
    snapK = snapK, slot = redirect.slot, slotOrig = slotOrig, redCode = redirect.code, fcPcs = redirect.fcPcs,
    fcOrig = fcOrig, proto = proto, stackRaise = stackRaise}
  job.appliedSlotVal = carrier
  job.appliedCode0 = code[1] % 4294967296
  job.guardKey = program.guardKey
  job.guardRunId = program.guardRunId
  job.nWords = #code do
    local lastCall = ir.lastCallWord(code);
    job.fireAux = lastCall and(codePtr +(lastCall + 1) * 4) or nil
  end
  job.restore = function()
    local currentSession = sessionKey()
    if job.session and currentSession and job.session ~= currentSession then
      if _G.__irx_j == job then
        _G.__irx_j = nil
      end
      return false,"job is from an old session (" .. job.session .. "), not restoring dead pointers"
    end
    memory_write("uintptr_t",job.slot,job.slotOrig)
    for _,pc in ipairs(job.fcPcs) do
      memory_write("int32_t",job.redCode + pc * 4,i32(job.fcOrig[pc]))
    end
    for i = 0,#code - 1 do
      memory_write("int32_t",job.code + i * 4,i32(job.snapCode[i]))
    end
    for i = 1,#constantSlots do
      local entry = job.kptr + job.physIdx[i] * 16
      memory_write("int32_t",entry,i32(job.snapK[i][1]))
      memory_write("int32_t",entry + 4,i32(job.snapK[i][2]))
      memory_write("int32_t",entry + 8,i32(job.snapK[i][3]))
      memory_write("int32_t",entry + 0xC,job.snapK[i][4])
    end
    if job.stackRaise then
      memory_write("int32_t",job.proto + 4,i32(job.stackRaise.orig))
    end
    local mismatches = {}
    if rq(job.slot) ~= job.slotOrig then
      mismatches[#mismatches + 1] = "slot"
    end
    for _,pc in ipairs(job.fcPcs) do
      if u32(job.redCode + pc * 4) ~= job.fcOrig[pc] then
        mismatches[#mismatches + 1] = "fastcall pc" .. pc
      end
    end
    for i = 0,#code - 1 do
      if u32(job.code + i * 4) ~= job.snapCode[i] then
        mismatches[#mismatches + 1] = "code " .. i
      end
    end
    for i = 1,#constantSlots do
      local entry = job.kptr + job.physIdx[i] * 16
      if u32(entry) ~= job.snapK[i][1] or u32(entry + 4) ~= job.snapK[i][2] or u32(entry + 8) ~= job.snapK[i][3] or ri(entry + 0xC) ~= job.snapK[i][4] then
        mismatches[#mismatches + 1] = "k " ..(i - 1)
      end
    end
    if job.stackRaise and u32(job.proto + 4) ~= job.stackRaise.orig then
      mismatches[#mismatches + 1] = "maxstacksize"
    end
    if #mismatches > 0 then
      return false,"restore readback mismatch: " .. table.concat(mismatches,", ")
    end
    job.restored = true
    return true
  end
  _G.__irx_j = job
  if stackRaise then
    memory_write("int32_t",proto + 4,i32(stackRaise.new))
    if u32(proto + 4) ~= stackRaise.new then
      local ok,err = job.restore()
      assert(false,"maxstacksize raise did not read back (restore: " .. tostring(ok) .. " " .. tostring(err) .. ")")
    end
  end
  for i = 0,#code - 1 do
    memory_write("int32_t",codePtr + i * 4,i32(code[i + 1]))
  end
  for i = 1,#constantSlots do
    local entry = kPtr + kSlots[i] * 16
    memory_write("int32_t",entry,i32(constantSlots[i][3]))
    memory_write("int32_t",entry + 4,i32(constantSlots[i][4]))
    if constantSlots[i][5] then
      memory_write("int32_t",entry + 8,i32(constantSlots[i][5]))
    end
    memory_write("int32_t",entry + 0xC,constantSlots[i][2])
  end
  local mismatches = {}
  for i = 0,#code - 1 do
    if u32(codePtr + i * 4) ~= code[i + 1] % 4294967296 then
      mismatches[#mismatches + 1] = "code " .. i
    end
  end
  for i = 1,#constantSlots do
    local entry = kPtr + kSlots[i] * 16
    if u32(entry) ~= constantSlots[i][3] or u32(entry + 4) ~= constantSlots[i][4] or(constantSlots[i][5] and u32(entry + 8) ~= constantSlots[i][5]) or ri(entry + 0xC) ~= constantSlots[i][2] then
      mismatches[#mismatches + 1] = "k " ..(i - 1)
    end
  end
  if #mismatches == 0 then
    for _,pc in ipairs(redirect.fcPcs) do
      memory_write("int32_t",redirect.code + pc * 4,i32(fcPatched[pc]))
    end
    for _,pc in ipairs(redirect.fcPcs) do
      if u32(redirect.code + pc * 4) ~= fcPatched[pc] then
        mismatches[#mismatches + 1] = "fastcall pc" .. pc
      end
    end
  end
  if #mismatches == 0 then
    memory_write("uintptr_t",redirect.slot,carrier)
    if rq(redirect.slot) ~= carrier then
      mismatches[#mismatches + 1] = "slot"
    end
  end
  if #mismatches > 0 then
    local ok,err = job.restore()
    fail("apply readback mismatch: " .. table.concat(mismatches,", ") .. "; rolled back " ..(ok and "OK" or("FAILED: " .. tostring(err))))
  end
  return job
end
local compileError = function(message)
  assert(false,tostring(message))
end
ir.CONST_FOLD = {["math.pi"] = math.pi,["math.huge"] = math.huge}
ir.VEC_FOLD = {["Vector3.zero"] = {0,0,0}, ["Vector3.one"] = {1,1,1}, ["Vector3.xAxis"] = {1,0,0},
  ["Vector3.yAxis"] = {0,1,0}, ["Vector3.zAxis"] = {0,0,1}}
ir.DEFAULT_IMPORTS = {["game"] = true, ["workspace"] = true, ["shared"] = true, ["Instance.new"] = true,
  ["Vector3.new"] = true, ["CFrame.new"] = true, ["Color3.new"] = true, ["Color3.fromRGB"] = true,
  ["UDim2.new"] = true, ["UDim.new"] = true, ["math.round"] = true, ["math.floor"] = true,
  ["math.ceil"] = true, ["math.abs"] = true, ["os.clock"] = true, ["os.time"] = true, ["tick"] = true,
  ["print"] = true, ["warn"] = true, ["tostring"] = true, ["tonumber"] = true, ["type"] = true,
  ["typeof"] = true, ["error"] = true, ["math.random"] = true, ["math.clamp"] = true, ["math.sqrt"] = true,
  ["math.min"] = true, ["math.max"] = true, ["math.sin"] = true, ["math.cos"] = true, ["math.tan"] = true,
  ["math.rad"] = true, ["math.deg"] = true, ["math.sign"] = true, ["math.log"] = true, ["math.exp"] = true,
  ["math.fmod"] = true, ["math.noise"] = true, ["string.char"] = true, ["string.rep"] = true,
  ["string.sub"] = true, ["string.upper"] = true, ["string.lower"] = true, ["string.len"] = true,
  ["string.format"] = true, ["string.byte"] = true, ["string.reverse"] = true, ["string.find"] = true,
  ["string.match"] = true, ["string.gsub"] = true, ["string.split"] = true, ["Vector2.new"] = true,
  ["CFrame.Angles"] = true, ["CFrame.lookAt"] = true, ["CFrame.fromEulerAnglesXYZ"] = true,
  ["Color3.fromHSV"] = true, ["Color3.fromHex"] = true, ["BrickColor.new"] = true,
  ["BrickColor.random"] = true, ["UDim2.fromScale"] = true, ["UDim2.fromOffset"] = true,
  ["NumberRange.new"] = true, ["NumberSequence.new"] = true, ["ColorSequence.new"] = true,
  ["TweenInfo.new"] = true, ["Ray.new"] = true, ["Rect.new"] = true, ["CFrame.identity"] = true,
  ["Vector2.zero"] = true, ["Vector2.one"] = true, ["Vector2.xAxis"] = true, ["Vector2.yAxis"] = true,
  ["PhysicalProperties.new"] = true, ["Region3.new"] = true, ["Vector3int16.new"] = true,
  ["Vector2int16.new"] = true, }
local LUA_KEYWORDS = {}
for _,keyword in ipairs({"local","if","then","elseif","else","end","return","not","and","or","true","false","nil","while","do","function","for","in","repeat","until","break"}) do
  LUA_KEYWORDS[keyword] = true
end
local COMPOUND_ASSIGN = {["+="] = "+", ["-="] = "-", ["*="] = "*", ["/="] = "/", ["//="] = "//", ["%="] = "%",
  ["^="] = "^", ["..="] = ".."}

-- ==========================================================================
-- compiler: lexer
-- ==========================================================================
local function lex(src)
  local tokens,pos,len,line = {},1,#src,1
  local function push(kind,value)
    tokens[#tokens + 1] = {t = kind,v = value,line = line}
  end
  while pos <= len do
    local ch = src:sub(pos,pos)
    if ch == "\n" then
      line = line + 1;
      pos = pos + 1
    elseif ch:match("%s") then
      pos = pos + 1
    elseif src:sub(pos,pos + 1) == "--" then
      if src:sub(pos + 2,pos + 3) == "[[" then
        local closeAt = src:find("]]",pos + 4,true);
        pos =(closeAt and closeAt + 2) or len + 1
      else
        local eol = src:find("\n",pos,true);
        pos = eol or len + 1
      end
    elseif src:sub(pos,pos + 1) == "[[" then
      local closeAt = src:find("]]",pos + 2,true);
      push("str",src:sub(pos + 2,(closeAt or len + 1) - 1));
      pos =(closeAt or len) + 2
    elseif ch:match("[%a_]") then
      local wordEnd = pos;
      while wordEnd <= len and src:sub(wordEnd,wordEnd):match("[%w_]") do
        wordEnd = wordEnd + 1
      end
      local word = src:sub(pos,wordEnd - 1);
      push(LUA_KEYWORDS[word] and "kw" or "name",word);
      pos = wordEnd
    elseif ch:match("%d") or(ch == "." and src:sub(pos + 1,pos + 1):match("%d")) then
      local scanEnd = pos;
      while scanEnd <= len and src:sub(scanEnd,scanEnd):match("[%deE%.%+%-xXaAbBcCdDfF]") do
        local digit = src:sub(scanEnd,scanEnd)
        if(digit == "+" or digit == "-") and not src:sub(scanEnd - 1,scanEnd - 1):match("[eE]") then
          break
        end
        scanEnd = scanEnd + 1
      end
      local num = tonumber(src:sub(pos,scanEnd - 1));
      assert(num,"bad number near line " .. line);
      push("num",num);
      pos = scanEnd
    elseif ch == "\"" or ch == "'" then
      local quote = ch;
      local j = pos + 1;
      local chars = {}
      while j <= len and src:sub(j,j) ~= quote do
        local c = src:sub(j,j)
        if c == "\\" then
          local esc = src:sub(j + 1,j + 1)
          local ESCAPES = {n = "\n",t = "\t",r = "\r",["\\"] = "\\",["\""] = "\"",["'"] = "'",["0"] = "\000"}
          chars[#chars + 1] = ESCAPES[esc] or esc;
          j = j + 2
        else
          chars[#chars + 1] = c;
          j = j + 1
        end
      end
      push("str",table.concat(chars));
      pos = j + 1
    else
      local three = src:sub(pos,pos + 2)
      local two = src:sub(pos,pos + 1)
      if three == "//=" or three == "..=" then
        push("op",three);
        pos = pos + 3
      elseif two == "==" or two == "~=" or two == "<=" or two == ">=" or two == ".." or two == "//" or two == "+=" or two == "-=" or two == "*=" or two == "/=" or two == "%=" or two == "^=" then
        push("op",two);
        pos = pos + 2
      else
        push("op",ch);
        pos = pos + 1
      end
    end
  end
  push("eof");
  return tokens
end

-- ==========================================================================
-- compiler: recursive-descent parser
-- ==========================================================================
local function parse(tokens)
  local pos = 1
  local function peek()
    return tokens[pos]
  end
  local function advance()
    local tok = tokens[pos];
    pos = pos + 1;
    return tok
  end
  local function check(kind,value)
    local tok = tokens[pos];
    return tok.t == kind and(value == nil or tok.v == value)
  end
  local function expect(kind,value)
    local tok = tokens[pos]
    if tok.t ~= kind or(value ~= nil and tok.v ~= value) then
      compileError(("parse error line %d: expected %s%s, got %s %s"):format(tok.line or - 1,kind,value and(" '" .. value .. "'") or "",tok.t,tostring(tok.v)))
    end
    pos = pos + 1;
    return tok
  end
  local parseExpr
  local parseTable

-- ==========================================================================
-- compiler: recursive-descent parser
-- ==========================================================================
  local function parseArgs()
    expect("op","(");
    local args = {}
    if not check("op",")") then
      args[#args + 1] = parseExpr()
      while check("op",",") do
        advance();
        args[#args + 1] = parseExpr()
      end
    end
    expect("op",")");
    return args
  end
  function parseTable()
    expect("op","{");
    local items = {}
    while not check("op","}") do
      if check("op","[") then
        advance();
        local key = parseExpr();
        expect("op","]");
        expect("op","=")
        local value = parseExpr()
        if key.k == "str" then
          items[#items + 1] = {kind = "named",name = key.v,v = value}
        else
          items[#items + 1] = {kind = "keyed",key = key,v = value}
        end
      elseif check("name") and tokens[pos + 1].t == "op" and tokens[pos + 1].v == "=" then
        local name = advance().v;
        advance();
        items[#items + 1] = {kind = "named",name = name,v = parseExpr()}
      else
        items[#items + 1] = {kind = "pos",v = parseExpr()}
      end
      if check("op",",") or check("op",";") then
        advance()
      else
        break
      end
    end
    expect("op","}");
    return {k = "table",items = items}
  end

-- ==========================================================================
-- compiler: recursive-descent parser
-- ==========================================================================
  local function parsePrimary()
    local tok = peek()
    if tok.t == "num" then
      advance();
      return {k = "num",v = tok.v}
    end
    if tok.t == "str" then
      advance();
      return {k = "str",v = tok.v}
    end
    if tok.t == "kw" and tok.v == "true" then
      advance();
      return {k = "bool",v = true}
    end
    if tok.t == "kw" and tok.v == "false" then
      advance();
      return {k = "bool",v = false}
    end
    if tok.t == "kw" and tok.v == "nil" then
      advance();
      return {k = "nil"}
    end
    if tok.t == "op" and tok.v == "(" then
      advance();
      local expr = parseExpr();
      expect("op",")");
      expr.paren = true;
      return expr
    end
    if tok.t == "name" then
      advance();
      return {k = "name",name = tok.v}
    end
    if tok.t == "op" and tok.v == "{" then
      return parseTable()
    end
    compileError(("parse error line %d: unexpected %s %s"):format(tok.line or - 1,tok.t,tostring(tok.v)))
  end

-- ==========================================================================
-- compiler: recursive-descent parser
-- ==========================================================================
  local function parseSuffix()
    local expr = parsePrimary()
    while true do
      if check("op",".") then
        advance();
        local field = expect("name").v
        local path = expr.k == "name" and(expr.name .. "." .. field)
        local folded = path and ir.CONST_FOLD[path]
        local vec = path and ir.VEC_FOLD[path]
        if folded then
          expr = {k = "num",v = folded}
        elseif vec then
          expr = {k = "vec",v = vec}
        else
          expr = {k = "index",obj = expr,field = field}
        end
      elseif check("op","[") then
        advance();
        local key = parseExpr();
        expect("op","]")
        if key.k == "str" then
          expr = {k = "index",obj = expr,field = key.v}
        else
          expr = {k = "indexdyn",obj = expr,key = key}
        end
      elseif check("op",":") then
        advance();
        local method = expect("name").v;
        local args = parseArgs()
        expr = {k = "methodcall",obj = expr,method = method,args = args}
      elseif check("op","(") then
        local args = parseArgs();
        expr = {k = "call",fn = expr,args = args}
      elseif check("op","{") then
        expr = {k = "call",fn = expr,args = {parseTable()}}
      else
        break
      end
    end
    return expr
  end
  local parseUnary

-- ==========================================================================
-- compiler: recursive-descent parser
-- ==========================================================================
  local function parsePow()
    local base = parseSuffix()
    if check("op","^") then
      advance();
      return {k = "arith",op = "^",a = base,b = parseUnary()}
    end
    return base
  end
  function parseUnary()
    if check("kw","not") then
      advance();
      return {k = "not",e = parseUnary()}
    end
    if check("op","#") then
      advance();
      return {k = "len",e = parseUnary()}
    end
    if check("op","-") then
      advance()
      local operand = parseUnary()
      if operand.k == "num" then
        return {k = "num",v = - operand.v}
      end
      return {k = "neg",e = operand}
    end
    return parsePow()
  end

-- ==========================================================================
-- compiler: recursive-descent parser
-- ==========================================================================
  local function parseMul()
    local expr = parseUnary()
    while check("op","*") or check("op","/") or check("op","%") or check("op","//") do
      local op = advance().v;
      expr = {k = "arith",op = op,a = expr,b = parseUnary()}
    end
    return expr
  end

-- ==========================================================================
-- compiler: recursive-descent parser
-- ==========================================================================
  local function parseAdd()
    local expr = parseMul()
    while check("op","+") or check("op","-") do
      local op = advance().v;
      expr = {k = "arith",op = op,a = expr,b = parseMul()}
    end
    return expr
  end

-- ==========================================================================
-- compiler: recursive-descent parser
-- ==========================================================================
  local function parseConcat()
    local expr = parseAdd()
    if not check("op","..") then
      return expr
    end
    local parts = {expr}
    while check("op","..") do
      advance();
      parts[#parts + 1] = parseAdd()
    end
    return {k = "concat",parts = parts}
  end

-- ==========================================================================
-- compiler: recursive-descent parser
-- ==========================================================================
  local function parseCompare()
    local expr = parseConcat()
    if check("op","==") then
      advance();
      return {k = "eq",a = expr,b = parseConcat()}
    end
    if check("op","~=") then
      advance();
      return {k = "ne",a = expr,b = parseConcat()}
    end
    for _,op in ipairs({"<","<=",">",">="}) do
      if check("op",op) then
        advance();
        return {k = "cmp",op = op,a = expr,b = parseConcat()}
      end
    end
    return expr
  end

-- ==========================================================================
-- compiler: recursive-descent parser
-- ==========================================================================
  local function parseAnd()
    local expr = parseCompare();
    while check("kw","and") do
      advance();
      expr = {k = "and",a = expr,b = parseCompare()}
    end;
    return expr
  end

-- ==========================================================================
-- compiler: recursive-descent parser
-- ==========================================================================
  local function parseOr()
    local expr = parseAnd();
    while check("kw","or") do
      advance();
      expr = {k = "or",a = expr,b = parseAnd()}
    end;
    return expr
  end
  parseExpr = parseOr
  local parseBlock

-- ==========================================================================
-- compiler: recursive-descent parser
-- ==========================================================================
  local function parseStatement()
    if check("kw","local") then
      advance()
      local names = {expect("name").v}
      while check("op",",") do
        advance();
        names[#names + 1] = expect("name").v
      end
      expect("op","=")
      local exprs = {parseExpr()}
      while check("op",",") do
        advance();
        exprs[#exprs + 1] = parseExpr()
      end
      return {k = "localdecl",names = names,exprs = exprs}
    elseif check("kw","return") then
      advance();
      local expr;
      if not(check("kw","end") or check("kw","else") or check("kw","elseif") or check("kw","until") or check("eof") or check("op",";")) then
        expr = parseExpr()
      end
      return {k = "ret",expr = expr}
    elseif check("kw","while") then
      advance();
      local cond = parseExpr();
      expect("kw","do");
      local body = parseBlock();
      expect("kw","end")
      return {k = "while",cond = cond,body = body}
    elseif check("kw","repeat") then
      advance();
      local body = parseBlock();
      expect("kw","until");
      local cond = parseExpr()
      return {k = "repeat",body = body,cond = cond}
    elseif check("kw","for") then
      advance();
      local varName = expect("name").v
      if check("op","=") then
        advance();
        local start = parseExpr();
        expect("op",",");
        local limit = parseExpr()
        local step;
        if check("op",",") then
          advance();
          step = parseExpr()
        end
        expect("kw","do");
        local body = parseBlock();
        expect("kw","end")
        return {k = "fornum",var = varName,start = start,limit = limit,step = step,body = body}
      end
      local names = {varName}
      while check("op",",") do
        advance();
        names[#names + 1] = expect("name").v
      end
      expect("kw","in")
      local exprs = {parseExpr()}
      while check("op",",") do
        advance();
        exprs[#exprs + 1] = parseExpr()
      end
      expect("kw","do");
      local body = parseBlock();
      expect("kw","end")
      return {k = "forin",names = names,exprs = exprs,body = body}
    elseif check("kw","break") then
      advance();
      return {k = "break"}
    elseif check("kw","do") then
      advance();
      local body = parseBlock();
      expect("kw","end");
      return {k = "do",body = body}
    elseif check("name","continue") and not(tokens[pos + 1].t == "op" and tokens[pos + 1].v ~= ";") then
      advance();
      return {k = "continue"}
    elseif check("op",";") then
      advance();
      return {k = "nop"}
    elseif check("kw","if") then
      advance();
      local clauses = {}
      local cond = parseExpr();
      expect("kw","then");
      local body = parseBlock()
      clauses[#clauses + 1] = {cond = cond,body = body}
      while check("kw","elseif") do
        advance();
        local cond = parseExpr();
        expect("kw","then");
        clauses[#clauses + 1] = {cond = cond,body = parseBlock()}
      end
      local elseBody;
      if check("kw","else") then
        advance();
        elseBody = parseBlock()
      end
      expect("kw","end");
      return {k = "if",clauses = clauses,els = elseBody}
    else
      local expr = parseSuffix()
      local function checkTarget(node)
        assert(node.k == "name" or node.k == "index" or node.k == "indexdyn","v1: assignment target must be a variable (x=...), field (a.b=...) or index (a[k]=...)")
      end
      if check("op",",") then
        local targets = {expr}
        while check("op",",") do
          advance();
          targets[#targets + 1] = parseSuffix()
        end
        expect("op","=")
        local exprs = {parseExpr()}
        while check("op",",") do
          advance();
          exprs[#exprs + 1] = parseExpr()
        end
        for _,target in ipairs(targets) do
          checkTarget(target)
        end
        return {k = "massign",targets = targets,exprs = exprs}
      elseif check("op","=") then
        advance();
        local value = parseExpr()
        checkTarget(expr)
        return {k = "assign",target = expr,expr = value}
      else
        local nextTok = peek()
        if nextTok.t == "op" and COMPOUND_ASSIGN[nextTok.v] then
          local op = COMPOUND_ASSIGN[advance().v];
          local value = parseExpr()
          checkTarget(expr)
          local rhs =(op == "..") and {k = "concat", parts = {expr,value}} or {k = "arith", op = op, a = expr,
            b = value}
          return {k = "assign",target = expr,expr = rhs}
        end
      end
      assert(expr.k == "call" or expr.k == "methodcall","v1: a bare expression statement must be a call")
      return {k = "exprstat",call = expr}
    end
  end
  function parseBlock()
    local stmts = {}
    while not(check("kw","end") or check("kw","else") or check("kw","elseif") or check("kw","until") or check("eof")) do
      local line = peek().line
      local stmt = parseStatement()
      stmt.line = stmt.line or line
      stmts[#stmts + 1] = stmt
    end
    return stmts
  end
  local block = parseBlock();
  expect("eof")
  return block
end

-- ==========================================================================
-- compiler: code generation
-- ==========================================================================
local function newCodegen(imports)
  return {code = {}, C = {}, cmap = {}, locals = {}, nactive = 0, lc = 0, imports = imports, lineOf = {},
    curLine = 0, loops = {}}
end
local function emit(cg,ins)
  cg.code[#cg.code + 1] = ins;
  cg.lineOf[#cg.code] = cg.curLine
end
local function newLabel(cg)
  cg.lc = cg.lc + 1;
  return "L" .. cg.lc
end
local function findLocalReg(cg,name)
  for i = #cg.locals,1,- 1 do
    if cg.locals[i].name == name then
      return cg.locals[i].reg
    end
  end
  return nil
end
local function addConst(cg,key,value)
  if cg.cmap[key] then
    return cg.cmap[key]
  end
  local index = #cg.C;
  cg.C[#cg.C + 1] = value;
  cg.cmap[key] = index;
  return index
end
local function kString(cg,value)
  return addConst(cg,"s:" .. value,{string = value})
end
local function kImport(cg,path)
  return addConst(cg,"i:" .. path,{import = path})
end
local function kNumber(cg,value)
  return addConst(cg,"n:" .. tostring(value),{number = value})
end
local function kVector(cg,xyz)
  return addConst(cg,"v:" .. xyz[1] .. "," .. xyz[2] .. "," .. xyz[3],{vector = {xyz[1],xyz[2],xyz[3]}})
end
local genExpr
local exprToReg
local genCondExpr
local function emitStringChar(cg,value,reg)
  local len = #value
  local last = reg + len
  if last >= cg.maxStack then
    compileError(string.format("string %q is not in game memory and is too long to build with string.char at R%d (%d chars, carrier has %d registers, max %d chars here)",value,reg,len,cg.maxStack,cg.maxStack - 1 - reg),0)
  end
  emit(cg,{"GETIMPORT",reg,kImport(cg,"string.char"),0,0})
  for i = 1,len do
    emit(cg,{"LOADN",reg + i,string.byte(value,i)})
  end
  emit(cg,{"CALL",reg,len + 1,2,0})
end
local function kName(cg,value,what)
  if cg.synth and cg.synth[value] then
    compileError(string.format("internal: %s %q is not in game memory but reached kName (the GETTABLE/SETTABLE string.char fallback was not applied here)",what,value),0)
  end
  return kString(cg,value)
end
local function flattenPrefix(expr)
  local suffixes = {}
  local node = expr
  while node.k == "index" or node.k == "indexdyn" or node.k == "methodcall" or node.k == "call" do
    suffixes[#suffixes + 1] = node
    node =(node.k == "call") and node.fn or node.obj
  end
  assert(node.k == "name","v1: prefix expression must start with a name")
  local ordered = {};
  for i = #suffixes,1,- 1 do
    ordered[#ordered + 1] = suffixes[i]
  end
  return node.name,ordered
end
local function genPrefix(cg,expr,dest,nresults)
  local base,suffixes = flattenPrefix(expr)
  local baseReg = findLocalReg(cg,base)
  local cur,suffixIdx
  if not baseReg and base == "Enum" and #suffixes == 2 and suffixes[1].k == "index" and suffixes[2].k == "index" and cg.synth and cg.synth[suffixes[2].field] and not cg.synth[suffixes[1].field] then
    emitStringChar(cg,suffixes[2].field,dest)
    return dest
  end
  if baseReg then
    cur = baseReg;
    suffixIdx = 1
  else
    local importParts = {base};
    local suffixStart = 1
    while suffixes[suffixStart] and suffixes[suffixStart].k == "index" do
      local importPath = table.concat(importParts,".") .. "." .. suffixes[suffixStart].field
      if cg.imports[importPath] then
        importParts[#importParts + 1] = suffixes[suffixStart].field;
        suffixStart = suffixStart + 1
      else
        break
      end
    end
    emit(cg,{"GETIMPORT",dest,kImport(cg,table.concat(importParts,".")),0,0})
    cur = dest;
    suffixIdx = suffixStart
  end
  for i = suffixIdx,#suffixes do
    local suffix = suffixes[i]
    local isLast =(i == #suffixes)
    local want = isLast and nresults or 1
    if suffix.k == "index" then
      if cg.synth and cg.synth[suffix.field] then
        local keyReg = dest + 1
        if cg.maxStack and keyReg >= cg.maxStack then
          compileError(string.format("field %q (built with string.char) needs a key register R%d but the carrier has %d (max register %d)",suffix.field,keyReg,cg.maxStack,cg.maxStack - 1),0)
        end
        emitStringChar(cg,suffix.field,keyReg)
        emit(cg,{"GETTABLE",dest,cur,keyReg});
        cur = dest
      else
        emit(cg,{"GETTABLEKS",dest,cur,0,kName(cg,suffix.field,"field")});
        cur = dest
      end
    elseif suffix.k == "indexdyn" then
      local keyReg = exprToReg(cg,suffix.key,dest + 1)
      if keyReg == dest + 1 and cg.maxStack and dest + 1 >= cg.maxStack then
        compileError(string.format("t[expr] index needs a key register R%d but the carrier has %d (max register %d)",dest + 1,cg.maxStack,cg.maxStack - 1),0)
      end
      emit(cg,{"GETTABLE",dest,cur,keyReg});
      cur = dest
    elseif suffix.k == "methodcall" then
      if suffix.method == "FireServer" or suffix.method == "InvokeServer" then
        compileError(":" .. suffix.method .. "() is not available in the demo",0)
      end
      if cg.synth and cg.synth[suffix.method] then
        local keyReg = dest + 2
        if cg.maxStack and keyReg >= cg.maxStack then
          compileError(string.format("method %q (built with string.char) needs registers up from R%d but the carrier has %d (max register %d)",suffix.method,keyReg,cg.maxStack,cg.maxStack - 1),0)
        end
        emit(cg,{"MOVE",dest + 1,cur})
        emitStringChar(cg,suffix.method,keyReg)
        emit(cg,{"GETTABLE",dest,dest + 1,keyReg})
        for i,arg in ipairs(suffix.args) do
          local argReg = dest + 1 + i
          genExpr(cg,arg,argReg)
        end
        emit(cg,{"CALL",dest,#suffix.args + 2,want + 1,0});
        cur = dest
      else
        emit(cg,{"NAMECALL",dest,cur,0,kName(cg,suffix.method,"method")})
        for i,arg in ipairs(suffix.args) do
          local argReg = dest + 1 + i
          genExpr(cg,arg,argReg)
        end
        emit(cg,{"CALL",dest,#suffix.args + 2,want + 1,0});
        cur = dest
      end
    else
      if cur ~= dest then
        emit(cg,{"MOVE",dest,cur});
        cur = dest
      end
      for i,arg in ipairs(suffix.args) do
        local argReg = dest + i
        genExpr(cg,arg,argReg)
      end
      emit(cg,{"CALL",dest,#suffix.args + 1,want + 1,0});
      cur = dest
    end
  end
  return dest
end
local function genTable(cg,node,dest)
  local positional,named = 0,0
  for _,item in ipairs(node.items) do
    if item.kind == "pos" then
      positional = positional + 1
    else
      named = named + 1
    end
  end
  local hashSize = 0
  if named > 0 then
    local hashBits = 0;
    while 2 ^ hashBits < named do
      hashBits = hashBits + 1
    end;
    hashSize = math.min(hashBits + 1,255)
  end
  emit(cg,{"NEWTABLE",dest,hashSize,0,positional})
  local batch = 16
  if cg.maxStack then
    batch = math.max(1,math.min(16,cg.maxStack - dest - 4))
  end
  local pending,arrayIndex = 0,1
  local function flushBatch()
    if pending > 0 then
      emit(cg,{"SETLIST",dest,dest + 1,pending + 1,arrayIndex})
      arrayIndex = arrayIndex + pending;
      pending = 0
    end
  end
  for _,item in ipairs(node.items) do
    local itemReg = dest + 1 + pending
    if item.kind == "pos" then
      if cg.maxStack and itemReg >= cg.maxStack then
        compileError(string.format("table literal needs register R%d for an array item but the carrier has %d (max register %d)",itemReg,cg.maxStack,cg.maxStack - 1),0)
      end
      genExpr(cg,item.v,itemReg);
      pending = pending + 1
      if pending >= batch then
        flushBatch()
      end
    elseif item.kind == "named" then
      local valueReg = exprToReg(cg,item.v,itemReg);
      local keyReg =(valueReg == itemReg) and itemReg + 1 or itemReg
      if cg.synth and cg.synth[item.name] then
        if cg.maxStack and keyReg >= cg.maxStack then
          compileError(string.format("table field %q (built with string.char) needs a key register R%d but the carrier has %d (max register %d)",item.name,keyReg,cg.maxStack,cg.maxStack - 1),0)
        end
        emitStringChar(cg,item.name,keyReg)
        emit(cg,{"SETTABLE",valueReg,dest,keyReg})
      else
        emit(cg,{"SETTABLEKS",valueReg,dest,0,kName(cg,item.name,"table field")})
      end
    else
      local keyReg = exprToReg(cg,item.key,itemReg);
      local valueSlot =(keyReg == itemReg) and itemReg + 1 or itemReg
      local valueReg = exprToReg(cg,item.v,valueSlot)
      emit(cg,{"SETTABLE",valueReg,dest,keyReg})
    end
  end
  flushBatch()
end
function genExpr(cg,node,dest)
  local kind = node.k
  if kind == "num" then
    if node.v == math.floor(node.v) and node.v >= - 32768 and node.v <= 32767 then
      emit(cg,{"LOADN",dest,node.v})
    else
      emit(cg,{"LOADK",dest,kNumber(cg,node.v)})
    end
  elseif kind == "str" then
    if cg.synth and cg.synth[node.v] then
      emitStringChar(cg,node.v,dest)
    else
      emit(cg,{"LOADK",dest,kString(cg,node.v)})
    end
  elseif kind == "vec" then
    emit(cg,{"LOADK",dest,kVector(cg,node.v)})
  elseif kind == "bool" then
    emit(cg,{"LOADB",dest,node.v and 1 or 0,0})
  elseif kind == "nil" then
    emit(cg,{"LOADNIL",dest})
  elseif kind == "name" then
    local reg = findLocalReg(cg,node.name)
    if reg then
      if reg ~= dest then
        emit(cg,{"MOVE",dest,reg})
      end
    else
      genPrefix(cg,node,dest,1)
    end
  elseif kind == "index" or kind == "indexdyn" or kind == "call" or kind == "methodcall" then
    genPrefix(cg,node,dest,1)
  elseif kind == "concat" then
    local count = #node.parts
    if cg.maxStack and dest + count - 1 >= cg.maxStack then
      compileError(string.format("concat of %d parts needs registers R%d..R%d but the carrier has %d (max register %d)",count,dest,dest + count - 1,cg.maxStack,cg.maxStack - 1),0)
    end
    for i = 1,count do
      genExpr(cg,node.parts[i],dest +(i - 1))
    end
    emit(cg,{"CONCAT",dest,dest,dest + count - 1})
  elseif kind == "neg" then
    local reg = exprToReg(cg,node.e,dest)
    emit(cg,{"MINUS",dest,reg})
  elseif kind == "arith" then
    local ARITH_OPS = {["+"] = "ADD",["-"] = "SUB",["*"] = "MUL",["/"] = "DIV"}
    local K_ARITH_OPS = {["%"] = "MODK",["//"] = "IDIVK",["^"] = "POWK"}
    if ARITH_OPS[node.op] then
      local left = exprToReg(cg,node.a,dest)
      local right = exprToReg(cg,node.b,(left == dest) and dest + 1 or dest)
      emit(cg,{ARITH_OPS[node.op],dest,left,right})
    elseif K_ARITH_OPS[node.op] then
      if node.b.k ~= "num" then
        compileError("'" .. node.op .. "' needs a constant right-hand side (only `x " .. node.op .. " <number>` is supported; the reg-reg " .. node.op .. " opcode for variable operands isn't derived live - it's rare in game code).",0)
      end
      local left = exprToReg(cg,node.a,dest)
      emit(cg,{K_ARITH_OPS[node.op],dest,left,kNumber(cg,node.b.v)})
    else
      compileError("unknown arithmetic operator '" .. tostring(node.op) .. "'",0)
    end
  elseif kind == "table" then
    genTable(cg,node,dest)
  elseif kind == "len" then
    local reg = exprToReg(cg,node.e,dest)
    emit(cg,{"LENGTH",dest,reg})
  elseif kind == "and" or kind == "or" then
    local label = newLabel(cg)
    genExpr(cg,node.a,dest)
    emit(cg,{(kind == "and") and "JUMPIFNOT" or "JUMPIF",dest,label})
    genExpr(cg,node.b,dest)
    emit(cg,{"LABEL",label})
  elseif kind == "eq" or kind == "ne" or kind == "cmp" or kind == "not" then
    local label = newLabel(cg)
    genCondExpr(cg,node,label,true,dest)
    emit(cg,{"LOADB",dest,0,1})
    emit(cg,{"LABEL",label})
    emit(cg,{"LOADB",dest,1,0})
  else
    compileError("cannot emit expr kind " .. tostring(kind))
  end
end
function exprToReg(cg,node,dest)
  if node.k == "name" then
    local reg = findLocalReg(cg,node.name);
    if reg then
      return reg
    end
  end
  genExpr(cg,node,dest);
  return dest
end
local function genAssign(cg,target,valueReg,scratch)
  if target.k == "name" then
    local reg = findLocalReg(cg,target.name)
    if not reg then
      compileError("v1: cannot assign to '" .. target.name .. "' - only locals and fields are assignable (global assignment / SETGLOBAL is not supported)",0)
    end
    if reg ~= valueReg then
      emit(cg,{"MOVE",reg,valueReg})
    end
  elseif target.k == "indexdyn" then
    local slot = scratch
    local objReg = exprToReg(cg,target.obj,slot);
    if objReg == slot then
      slot = slot + 1
    end
    local keyReg = exprToReg(cg,target.key,slot);
    if keyReg == slot then
      slot = slot + 1
    end
    emit(cg,{"SETTABLE",valueReg,objReg,keyReg})
  else
    local slot = scratch
    local objReg = exprToReg(cg,target.obj,slot);
    if objReg == slot then
      slot = slot + 1
    end
    if cg.synth and cg.synth[target.field] then
      local keyReg = slot
      if cg.maxStack and keyReg >= cg.maxStack then
        compileError(string.format("property %q (built with string.char) needs a key register R%d but the carrier has %d (max register %d)",target.field,keyReg,cg.maxStack,cg.maxStack - 1),0)
      end
      emitStringChar(cg,target.field,keyReg)
      emit(cg,{"SETTABLE",valueReg,objReg,keyReg})
    else
      emit(cg,{"SETTABLEKS",valueReg,objReg,0,kName(cg,target.field,"property")})
    end
  end
end
function genCondExpr(cg,node,target,whenTrue,base)
  base = base or cg.nactive
  if node.k == "not" then
    genCondExpr(cg,node.e,target,not whenTrue,base);
    return
  end
  if node.k == "and" then
    if not whenTrue then
      genCondExpr(cg,node.a,target,false,base);
      genCondExpr(cg,node.b,target,false,base)
    else
      local skip = newLabel(cg);
      genCondExpr(cg,node.a,skip,false,base);
      genCondExpr(cg,node.b,target,true,base);
      emit(cg,{"LABEL",skip})
    end
    return
  end
  if node.k == "or" then
    if whenTrue then
      genCondExpr(cg,node.a,target,true,base);
      genCondExpr(cg,node.b,target,true,base)
    else
      local skip = newLabel(cg);
      genCondExpr(cg,node.a,skip,true,base);
      genCondExpr(cg,node.b,target,false,base);
      emit(cg,{"LABEL",skip})
    end
    return
  end
  if node.k == "cmp" then
    local leftReg = exprToReg(cg,node.a,base)
    local rightBase =(leftReg == base) and base + 1 or base
    local rightReg = exprToReg(cg,node.b,rightBase)
    local a,b = leftReg,rightReg
    if node.op == ">" or node.op == ">=" then
      a,b = rightReg,leftReg
    end
    local inclusive =(node.op == "<=" or node.op == ">=")
    local op
    if whenTrue then
      op = inclusive and "JUMPIFLE" or "JUMPIFLT"
    else
      op = inclusive and "JUMPIFNOTLE" or "JUMPIFNOTLT"
    end
    emit(cg,{op,a,target,b})
    return
  end
  if node.k == "eq" or node.k == "ne" then
    local leftReg = exprToReg(cg,node.a,base)
    local rightBase =(leftReg == base) and base + 1 or base
    local rightReg = exprToReg(cg,node.b,rightBase)
    local isEq =(node.k == "eq")
    local jumpIfEq =(isEq == whenTrue)
    emit(cg,{jumpIfEq and "JUMPIFEQ" or "JUMPIFNOTEQ",leftReg,target,rightReg})
    return
  end
  local reg = base
  genExpr(cg,node,reg)
  emit(cg,{whenTrue and "JUMPIF" or "JUMPIFNOT",reg,target})
end
local genBlock
local function genStatement(cg,stmt)
  if stmt.line then
    cg.curLine = stmt.line
  end
  if stmt.k == "localdecl" then
    local names,exprs = stmt.names,stmt.exprs
    local base = cg.nactive
    if cg.maxStack and base + #names - 1 >= cg.maxStack then
      compileError(string.format("local declaration of %d names needs registers up to R%d but the carrier has %d (max register %d)",#names,base + #names - 1,cg.maxStack,cg.maxStack - 1),0)
    end
    for i = 1,#names do
      local reg = base +(i - 1)
      if exprs[i] then
        genExpr(cg,exprs[i],reg)
      else
        emit(cg,{"LOADNIL",reg})
      end
    end
    for i = #names + 1,#exprs do
      genExpr(cg,exprs[i],base + #names)
    end
    for i = 1,#names do
      cg.locals[#cg.locals + 1] = {name = names[i],reg = base +(i - 1)}
    end
    cg.nactive = base + #names
  elseif stmt.k == "assign" then
    if stmt.target.k == "name" then
      local reg = findLocalReg(cg,stmt.target.name)
      if not reg then
        compileError("v1: cannot assign to '" .. stmt.target.name .. "' - only locals and fields are assignable (global assignment / SETGLOBAL is not supported)",0)
      end
      local base = cg.nactive
      local valueReg = exprToReg(cg,stmt.expr,base)
      if valueReg ~= reg then
        emit(cg,{"MOVE",reg,valueReg})
      end
    elseif stmt.target.k == "indexdyn" then
      local slot = cg.nactive
      local objReg = exprToReg(cg,stmt.target.obj,slot);
      if objReg == slot then
        slot = slot + 1
      end
      local keyReg = exprToReg(cg,stmt.target.key,slot);
      if keyReg == slot then
        slot = slot + 1
      end
      local valueReg = exprToReg(cg,stmt.expr,slot);
      if valueReg == slot then
        slot = slot + 1
      end
      emit(cg,{"SETTABLE",valueReg,objReg,keyReg})
    elseif cg.synth and cg.synth[stmt.target.field] then
      local slot = cg.nactive
      local objReg = exprToReg(cg,stmt.target.obj,slot);
      if objReg == slot then
        slot = slot + 1
      end
      local valueReg = exprToReg(cg,stmt.expr,slot);
      if valueReg == slot then
        slot = slot + 1
      end
      local keyReg = slot
      if cg.maxStack and keyReg >= cg.maxStack then
        compileError(string.format("property %q (built with string.char) needs a key register R%d but the carrier has %d (max register %d)",stmt.target.field,keyReg,cg.maxStack,cg.maxStack - 1),0)
      end
      emitStringChar(cg,stmt.target.field,keyReg)
      emit(cg,{"SETTABLE",valueReg,objReg,keyReg})
    else
      local slot = cg.nactive
      local objReg = exprToReg(cg,stmt.target.obj,slot)
      local valueSlot =(objReg == slot) and slot + 1 or slot
      local valueReg = exprToReg(cg,stmt.expr,valueSlot)
      emit(cg,{"SETTABLEKS",valueReg,objReg,0,kName(cg,stmt.target.field,"property")})
    end
  elseif stmt.k == "massign" then
    local base = cg.nactive
    local valueRegs = {}
    for i = 1,#stmt.targets do
      if stmt.exprs[i] then
        genExpr(cg,stmt.exprs[i],base)
      else
        emit(cg,{"LOADNIL",base})
      end
      valueRegs[i] = base;
      base = base + 1
    end
    for i = #stmt.targets + 1,#stmt.exprs do
      genExpr(cg,stmt.exprs[i],base)
    end
    if cg.maxStack and base >= cg.maxStack then
      compileError(string.format("multiple assignment of %d targets needs registers up to about R%d but the carrier has %d (max register %d)",#stmt.targets,base,cg.maxStack,cg.maxStack - 1),0)
    end
    for i = 1,#stmt.targets do
      genAssign(cg,stmt.targets[i],valueRegs[i],base)
    end
  elseif stmt.k == "exprstat" then
    genPrefix(cg,stmt.call,cg.nactive,0)
  elseif stmt.k == "if" then
    local endLabel = newLabel(cg)
    for _,clause in ipairs(stmt.clauses) do
      local isLast =(_ == #stmt.clauses)
      local nextLabel =(isLast and not stmt.els) and endLabel or newLabel(cg)
      genCondExpr(cg,clause.cond,nextLabel,false)
      genBlock(cg,clause.body)
      if not(isLast and not stmt.els) then
        emit(cg,{"JUMP",0,endLabel})
      end
      if nextLabel ~= endLabel then
        emit(cg,{"LABEL",nextLabel})
      end
    end
    if stmt.els then
      genBlock(cg,stmt.els)
    end
    emit(cg,{"LABEL",endLabel})
  elseif stmt.k == "while" then
    local top,breakLabel = newLabel(cg),newLabel(cg)
    emit(cg,{"LABEL",top})
    genCondExpr(cg,stmt.cond,breakLabel,false)
    cg.loops[#cg.loops + 1] = {brk = breakLabel,cont = top,back = true}
    genBlock(cg,stmt.body)
    cg.loops[#cg.loops] = nil emit(cg,{"JUMPBACK",0,top})
    emit(cg,{"LABEL",breakLabel})
  elseif stmt.k == "repeat" then
    local top,contLabel,breakLabel = newLabel(cg),newLabel(cg),newLabel(cg)
    emit(cg,{"LABEL",top})
    local localMark,activeMark = #cg.locals,cg.nactive
    cg.loops[#cg.loops + 1] = {brk = breakLabel,cont = contLabel,back = false}
    for _,inner in ipairs(stmt.body) do
      genStatement(cg,inner)
    end
    cg.loops[#cg.loops] = nil emit(cg,{"LABEL",contLabel})
    genCondExpr(cg,stmt.cond,breakLabel,true)
    while #cg.locals > localMark do
      cg.locals[#cg.locals] = nil
    end
    cg.nactive = activeMark
    emit(cg,{"JUMPBACK",0,top})
    emit(cg,{"LABEL",breakLabel})
  elseif stmt.k == "fornum" then
    local base = cg.nactive
    if cg.maxStack and base + 2 >= cg.maxStack then
      compileError(string.format("numeric for needs registers R%d..R%d but the carrier has %d (max register %d)",base,base + 2,cg.maxStack,cg.maxStack - 1),0)
    end
    local function isSimple(node)
      return node == nil or node.k == "num" or(node.k == "name" and findLocalReg(cg,node.name) ~= nil)
    end
    local clauses = {{n = stmt.start,slot = base + 2}, {n = stmt.limit,slot = base},
      {n = stmt.step,slot = base + 1}}
    local scratch = base + 3
    for _,clause in ipairs(clauses) do
      if not isSimple(clause.n) then
        clause.reg = exprToReg(cg,clause.n,scratch);
        if clause.reg == scratch then
          scratch = scratch + 1
        end
      end
    end
    for _,clause in ipairs(clauses) do
      if clause.reg then
        emit(cg,{"MOVE",clause.slot,clause.reg})
      elseif clause.n == nil then
        emit(cg,{"LOADN",clause.slot,1})
      else
        genExpr(cg,clause.n,clause.slot)
      end
    end
    local bodyLabel,contLabel,breakLabel = newLabel(cg),newLabel(cg),newLabel(cg)
    emit(cg,{"FORNPREP",base,breakLabel})
    emit(cg,{"LABEL",bodyLabel})
    local localMark = #cg.locals
    cg.locals[#cg.locals + 1] = {name = stmt.var,reg = base + 2}
    cg.nactive = base + 3
    cg.loops[#cg.loops + 1] = {brk = breakLabel,cont = contLabel,back = false}
    genBlock(cg,stmt.body)
    cg.loops[#cg.loops] = nil emit(cg,{"LABEL",contLabel})
    emit(cg,{"FORNLOOP",base,bodyLabel})
    emit(cg,{"LABEL",breakLabel})
    while #cg.locals > localMark do
      cg.locals[#cg.locals] = nil
    end
    cg.nactive = base
  elseif stmt.k == "forin" then
    local base = cg.nactive
    local varCount = #stmt.names
    local slotCount = math.max(varCount,2)
    if cg.maxStack and base + 2 + slotCount >= cg.maxStack then
      compileError(string.format("for-in needs registers R%d..R%d but the carrier has %d (max register %d)",base,base + 2 + slotCount,cg.maxStack,cg.maxStack - 1),0)
    end
    local exprs = stmt.exprs
    if #exprs == 1 and(exprs[1].k == "call" or exprs[1].k == "methodcall") then
      genPrefix(cg,exprs[1],base,3)
    else
      for i = 1,3 do
        if exprs[i] then
          genExpr(cg,exprs[i],base + i - 1)
        else
          emit(cg,{"LOADNIL",base + i - 1})
        end
      end
      for i = 4,#exprs do
        genExpr(cg,exprs[i],base + 3)
      end
    end
    local prep,aux = "FORGPREP",varCount
    local iterExpr = exprs[1]
    if #exprs == 1 and iterExpr.k == "call" and iterExpr.fn.k == "name" and #iterExpr.args == 1 and not findLocalReg(cg,iterExpr.fn.name) then
      if iterExpr.fn.name == "ipairs" then
        prep,aux = "FORGPREP_INEXT",varCount + 0x80000000
      elseif iterExpr.fn.name == "pairs" then
        prep = "FORGPREP_NEXT"
      end
    end
    local bodyLabel,contLabel,breakLabel = newLabel(cg),newLabel(cg),newLabel(cg)
    emit(cg,{prep,base,contLabel})
    emit(cg,{"LABEL",bodyLabel})
    local localMark = #cg.locals
    for _,name in ipairs(stmt.names) do
      cg.locals[#cg.locals + 1] = {name = name,reg = base + 2 + _}
    end
    cg.nactive = base + 3 + slotCount
    cg.loops[#cg.loops + 1] = {brk = breakLabel,cont = contLabel,back = false}
    genBlock(cg,stmt.body)
    cg.loops[#cg.loops] = nil emit(cg,{"LABEL",contLabel})
    emit(cg,{"FORGLOOP",base,bodyLabel,aux})
    emit(cg,{"LABEL",breakLabel})
    while #cg.locals > localMark do
      cg.locals[#cg.locals] = nil
    end
    cg.nactive = base
  elseif stmt.k == "break" or stmt.k == "continue" then
    local loop = cg.loops[#cg.loops]
    if not loop then
      compileError("'" .. stmt.k .. "' outside a loop",0)
    end
    if stmt.k == "break" then
      emit(cg,{"JUMP",0,loop.brk})
    elseif loop.back then
      emit(cg,{"JUMPBACK",0,loop.cont})
    else
      emit(cg,{"JUMP",0,loop.cont})
    end
  elseif stmt.k == "do" then
    genBlock(cg,stmt.body)
  elseif stmt.k == "nop" then
  elseif stmt.k == "ret" then
    if not stmt.expr then
      emit(cg,{"RETURN",0,1})
    else
      local expr = stmt.expr
      local dest =(expr.k == "num" or expr.k == "str" or expr.k == "bool" or expr.k == "nil") and 0 or cg.nactive
      local reg = exprToReg(cg,expr,dest)
      emit(cg,{"RETURN",reg,2})
    end
  else
    compileError("unknown stmt " .. tostring(stmt.k))
  end
end
function genBlock(cg,body)
  local localMark = #cg.locals;
  local activeMark = cg.nactive
  for _,stmt in ipairs(body) do
    genStatement(cg,stmt)
  end
  while #cg.locals > localMark do
    cg.locals[#cg.locals] = nil
  end
  cg.nactive = activeMark
end

-- ==========================================================================
-- compiler: source text -> instruction list
-- ==========================================================================
function ir.compile(source,opts)
  opts = opts or {}
  local imports = opts.imports or ir.DEFAULT_IMPORTS
  local tokens = lex(source)
  local ast = parse(tokens)
  if opts.defaultReturn and not(ast[#ast] and ast[#ast].k == "ret") then
    local extra = parse(lex("return " .. opts.defaultReturn))
    for _,stmt in ipairs(extra) do
      stmt.line = stmt.line or 0;
      ast[#ast + 1] = stmt
    end
  end
  local cg = newCodegen(imports)
  cg.synth = opts.synth
  cg.maxStack = opts.maxStack or 20
  for i,name in ipairs(opts.params or {}) do
    cg.locals[#cg.locals + 1] = {name = name,reg = i - 1}
  end
  cg.nactive = #(opts.params or {})
  genBlock(cg,ast)
  local last = cg.code[#cg.code]
  local hasReturn = last and last[1] == "RETURN"
  if not hasReturn and opts.ensureReturn ~= false then
    emit(cg,{"RETURN",0,1})
  end
  return {code = cg.code,constants = cg.C,source = source,lines = cg.lineOf}
end
ir.GUARD_KEY = "_refresh"
ir.DEFAULT_REDIRECT = {func = "Update", import = "tick", uniq = "lastUserPanCamera", preferRan = true,

-- ==========================================================================
-- public API: run-once guard wrapper around the source
-- ==========================================================================
  params = {}, passthrough = "tick()"} function ir.guardedSource(source,opts)
  opts = opts or {}
  if opts.guard == false then
    return source
  end
  local guardKey = opts.guardKey or ir.GUARD_KEY
  local runId = opts.runId or 1
  local ret = opts.ret;
  if ret == nil then
    ret = 0
  end
  assert(runId == math.floor(runId) and runId >= 0 and runId <= 32767,"runId " .. tostring(runId) .. " must be an integer in 0..32767 (LOADN immediate)")
  local prefix = string.format("if game.Workspace:GetAttribute(%q) == %d then return %s end\n" .. "game.Workspace:SetAttribute(%q, %d)\n",guardKey,runId,tostring(ret),guardKey,runId)
  return prefix .. source
end

-- ==========================================================================
-- public API entry point
-- ==========================================================================
function ir.run(source,opts)
  opts = opts or {}
  assert(ir.execute,"IR.run needs ir_inject.lua loaded first (IR.execute is missing)")
  local marks,phase = {},os.clock()
  local function mark(label)
    local now = os.clock()
    marks[#marks + 1] = string.format("%s %.0fms",label,(now - phase) * 1000)
    phase = now
  end
  if ir.gcReset then
    ir.gcReset()
  end
  if opts.runId == nil then
    _G.__irx_n =((_G.__irx_n or 0) % 32000) + 1
    opts = setmetatable({runId = _G.__irx_n},{__index = opts})
  end
  local redirect = opts.redirect or ir.DEFAULT_REDIRECT
  local params = opts.params or redirect.params
  local passthrough =(opts.passthrough ~= false) and redirect.passthrough or nil
  if passthrough or opts.params then
    local derived = {params = params}
    if passthrough then
      if opts.ret == nil then
        derived.ret = passthrough
      end
      if opts.defaultReturn == nil then
        derived.defaultReturn = passthrough
      end
    end
    opts = setmetatable(derived,{__index = opts})
  end
  if opts.maxStack == nil then
    local carrier = opts.carrier or(ir.findDefaultCarrier and ir.findDefaultCarrier())
    local proto = carrier and memory_read("uintptr_t",carrier + 0x18)
    local maxStack = proto and proto > 0x10000 and memory_read("int32_t",proto +(ir.MAXSTACK or 7)) % 256
    if maxStack and opts.raiseStack ~= false and ir.RAISE_MAXSTACK then
      maxStack = math.max(maxStack,ir.RAISE_MAXSTACK)
    end
    if maxStack and maxStack > 0 then
      opts = setmetatable({maxStack = maxStack},{__index = opts})
    end
  end
  mark("carrier")
  local guarded = ir.guardedSource(source,opts)
  local program = ir.compile(guarded,opts)
  if opts.check ~= false and opts.synth ~= false and ir.harvestString then
    local synth,missingList = {},{}
    for _,constant in ipairs(program.constants) do
      if constant.string and not ir.harvestString(constant.string) then
        synth[constant.string] = true;
        missingList[#missingList + 1] = string.format("%q",constant.string)
      end
    end
    if #missingList > 0 then
      program = ir.compile(guarded,setmetatable({synth = synth},{__index = opts}))
      note("IR.run: built with string.char (not in game memory): " .. table.concat(missingList,", "))
    end
  end
  mark("compile")
  program.redirect = redirect
  program.params = opts.params
  program.carrier = opts.carrier
  program.kSlots = opts.kSlots
  program.raiseStack = opts.raiseStack
  program.guardKey = opts.guard ~= false and(opts.guardKey or ir.GUARD_KEY) or nil
  program.guardRunId = opts.runId
  if opts.check ~= false and ir.checkConstants then
    local missing = ir.checkConstants(program.constants)
    local guardKey = opts.guard ~= false and(opts.guardKey or ir.GUARD_KEY) or nil
    for _,item in ipairs(missing) do
      if guardKey and string.find(item,string.format("%q",guardKey),1,true) then
        compileError("IR.run: run-once guard key " .. string.format("%q",guardKey) .. " is not interned in game memory (guard key is still unsolved). Pass {guard=false} or an interned opts.guardKey",0)
      end
    end
    assert(#missing == 0,"IR.run: these constants are not in game memory (cannot mint strings): " .. table.concat(missing,", "))
  end
  mark("constants")
  local job = ir.execute(program)
  mark("inject")
  ir.lastTiming = marks
  if opts.dryRun or opts.keep then
    return job
  end
  if ir.awaitFireAndRestore then
    ir.awaitFireAndRestore(job,opts)
  end
  return job
end

-- ==========================================================================
-- entry point
-- ==========================================================================
local function main(source,opts)
  opts = opts or {}
  local timing = opts.timing or _G.__irx_timing
  log("Injecting...")
  local ok,job = pcall(ir.run,source,{keep = true})
  if not ok then
    warnLog("Injection failed: " .. tostring(job))
    return
  end
  if type(job) ~= "table" then
    warnLog("Injection failed: no job produced")
    return
  end
  log("Injected!")
  log("Running the script")
  local start = os.clock()
  local ranOk,err,fired = ir.awaitFireAndRestore(job)
  if fired then
    log(string.format("Script ran - %dms",(os.clock() - start) * 1000))
  else
    warnLog("Script did not run (timed out) - restored")
  end
  if timing then
    local marks = {}
    for _,item in ipairs(ir.lastTiming or {}) do
      marks[#marks + 1] = item
    end
    marks[#marks + 1] = string.format("fire %.0fms",(os.clock() - start) * 1000)
    _G.IR.lastTiming = marks
    log("IR timing: " .. table.concat(marks,", "))
  end
end
_G.IR = {run = main}
return _G.IR
