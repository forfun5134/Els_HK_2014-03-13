# Lua bytecode — findings & plan

All 4,498 `.lua` members in the KOMs are **Lua 5.1 bytecode** (not source),
encrypted with XORCRC (Algorithm 2). After decrypt + zlib-inflate:

- Header: `1B 4B 4C 81 02 …` (custom; standard Lua 5.1 is `1B 4C 75 61 51…`).
- VM: `lua_tinker` (custom binding layer over Lua 5.1; `lua_getencoding`,
  `lua_tinker::dobuffer` in x2.exe). `DoMemoryNotEncrypt` (x2.exe.c:375218)
  runs bytecode (first byte `0x1B`) or BOM-stripped source.
- String constants are intact and readable (e.g. `AddPosY_LUA`,
  `StateChange_LUA`, `LEFT_TOP`, `CHANGE_TIME`, UI control names) —
  these are the authoritative UI/script strings (user rule: no invented text).
- Instruction encoding does not match stock Lua 5.1 opcodes at naive
  alignment; the loader is custom. Full format RE is pending.

## Plan

1. Disassemble the custom bytecode (write a TS disassembler; validate
   against known strings/opcode patterns).
2. Implement a Lua 5.1-compatible VM in TypeScript exposing the same
   `*_LUA` bindings (3,619 in x2.exe.c) so original scripts run unmodified.
3. Until then, the client implements game logic from the decompiled C++
   (`CX2Game`, `CX2State*`, `CX2Unit`, …) and uses extracted strings only.

## Verified extraction

`src/kom/xor-crc.ts` + `src/kom/kom.ts` reproduce the client's
`LoadMassFile`/`_GetMemberFile` path byte-for-byte (zlib Adler-32 passes).
