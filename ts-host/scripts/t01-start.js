"use strict";

const assert = require("assert");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const core = require("../../ts/bdsx/core");
const { bedrock_server_exe, cgate, NativePointer, VoidPointer } = core;
const { PdbCacheReader } = require("../pdbcache");

console.log("[t01-start] Verifying Node version, linked binding, bedrock_server_exe, and forwarded exports...");

// 1. Node version must be v26.15.0
assert.strictEqual(process.version, "v26.15.0", `Expected v26.15.0, got ${process.version}`);

// 2. process._linkedBinding("bdsx_core") works and matches core.ts export
const linked = process._linkedBinding("bdsx_core");
assert.ok(linked && typeof linked === "object");
assert.strictEqual(linked, core, "core.ts must load the linked binding directly");
assert.strictEqual(cgate.bdsxCoreVersion, "2.0.0-v8-phase2a");

// 3. Every member of bedrock_server_exe is accurate
const exePath = process.execPath;
const actualMd5 = crypto.createHash("md5").update(fs.readFileSync(exePath)).digest("hex");
assert.strictEqual(bedrock_server_exe.md5, actualMd5, "bedrock_server_exe.md5 must match exe MD5");

const cache = new PdbCacheReader();
assert.strictEqual(cache.md5Hex, actualMd5);

assert.ok(typeof bedrock_server_exe.argc === "number" && bedrock_server_exe.argc >= 3);
assert.ok(bedrock_server_exe.args instanceof VoidPointer && bedrock_server_exe.args.isNotNull());
const argv0 = bedrock_server_exe.args.as(NativePointer).getPointer(0).getString();
assert.ok(argv0.toLowerCase().includes("standin_server"), `Unexpected argv[0]: ${argv0}`);
const argv1 = bedrock_server_exe.args.as(NativePointer).getPointer(8).getString();
assert.ok(argv1.toLowerCase().includes("entry.js"), `Unexpected argv[1]: ${argv1}`);

assert.strictEqual(typeof bedrock_server_exe.argsLine, "string");
assert.ok(bedrock_server_exe.argsLine.toLowerCase().includes("standin_server"));

const exeBase = cgate.GetModuleHandleW(null);
assert.ok(bedrock_server_exe.main instanceof VoidPointer);
assert.strictEqual(bedrock_server_exe.main.subptr(exeBase), cache.mainRva, "bedrock_server_exe.main must equal exeBase + mainRva");

assert.ok(bedrock_server_exe.mainOriginal12Bytes instanceof VoidPointer && bedrock_server_exe.mainOriginal12Bytes.isNotNull());
const orig12 = bedrock_server_exe.mainOriginal12Bytes.add(0).getBuffer(12, 0);
assert.strictEqual(orig12.length, 12);
assert.ok(orig12.some((b) => b !== 0), "mainOriginal12Bytes must contain non-zero machine code");

// While patched before launcher restores main, first 2 bytes at main must be 48 B8 (mov rax, imm64)
const currentPrologue = bedrock_server_exe.main.add(0).getBuffer(12, 0);
assert.strictEqual(currentPrologue[0], 0x48);
assert.strictEqual(currentPrologue[1], 0xb8);
assert.strictEqual(currentPrologue[10], 0xff);
assert.strictEqual(currentPrologue[11], 0xe0);

assert.strictEqual(typeof bedrock_server_exe.forceKill, "function");

// 4. All forwarded exports of VCRUNTIME140_1.dll resolve to VCRUNTIME140_1_.dll
const proxyMod = cgate.GetModuleHandleW("VCRUNTIME140_1.dll");
const realMod = cgate.GetModuleHandleW("VCRUNTIME140_1_.dll");
assert.ok(proxyMod.isNotNull(), "VCRUNTIME140_1.dll must be loaded");
assert.ok(realMod.isNotNull(), "VCRUNTIME140_1_.dll must be loaded");
assert.strictEqual(proxyMod.equals(realMod), false, "Proxy and real VCRUNTIME140_1_ must be distinct modules");

for (const exp of ["__CxxFrameHandler4", "__NLG_Dispatch2", "__NLG_Return2"]) {
    const viaProxy = cgate.GetProcAddress(proxyMod, exp);
    const viaReal = cgate.GetProcAddress(realMod, exp);
    assert.ok(viaProxy.isNotNull(), `Forwarded export ${exp} must resolve`);
    assert.ok(viaReal.isNotNull(), `Real export ${exp} must resolve`);
    assert.ok(viaProxy.equals(viaReal), `Forwarded export ${exp} must resolve directly to VCRUNTIME140_1_.dll`);
}

console.log("[t01-start] ALL PASSED!");
