"use strict";

const assert = require("assert");

const { chakraUtil, VoidPointer } = require("../ts/bdsx/core");
const { makefunc } = require("../ts/bdsx/makefunc");
const { int32_t } = require("../ts/bdsx/nativetype");
const { asm } = require("../ts/bdsx/assembler");
require("../ts/bdsx/codealloc");

if (typeof global.gc !== "function") {
    throw new Error("05-gc-stress.test.js must be run with --expose-gc");
}

console.log("[05-gc-stress] Running 10,000 thunk + JsValueRef GC stress test...");

// Tiny native caller: int32 call_thunk(int32 (*fn)(int32), int32 arg)
// AND JsValueRef echo_ref(JsValueRef v)
const helpers = asm().compile(`
proc call_thunk
    mov rax, rcx
    mov ecx, edx
    jmp rax
endp

proc echo_ref
    mov rax, rcx
    ret
endp
`).allocs();

const callThunk = makefunc.js(helpers.call_thunk, int32_t, null, VoidPointer, int32_t);
const echoRef = makefunc.js(helpers.echo_ref, makefunc.JsValueRef, null, makefunc.JsValueRef);

// FinalizationRegistry callbacks never run once the registry itself is collected. V8 in Node 26
// does not keep a local of an async function alive across an await when nothing uses it later,
// so the round holds its registry until its last check.
function keepAlive(value) {
    return value;
}

function forceFullGc() {
    global.gc({ type: "minor" });
    global.gc({ type: "major" });
    global.gc();
}

async function flushGcTurns(turns = 6) {
    for (let i = 0; i < turns; i++) {
        forceFullGc();
        await new Promise((r) => setImmediate(r));
    }
    forceFullGc();
}

function populateBatch(count, roundNum, thunks, weakRefs, registry, refObjects) {
    for (let i = 0; i < count; i++) {
        const captured = { id: i, round: roundNum, tag: `obj-${roundNum}-${i}` };
        const fn = (x) => captured.id * 3 + x + captured.round;
        thunks[i] = makefunc.np(fn, int32_t, null, int32_t);
        weakRefs[i] = new WeakRef(fn);
        registry.register(fn, i);

        // Also stress JsValueRef passing through native (fresh object each time)
        const ephemeral = { seq: i, str: `ref-${i}` };
        refObjects[i] = ephemeral;
        const echoed = echoRef(ephemeral);
        if (echoed !== ephemeral) {
            throw new Error(`JsValueRef echo mismatch at i=${i}`);
        }
    }
}

async function runRound(roundNum, count) {
    console.log(`[05-gc-stress] Round ${roundNum}: creating ${count} np thunks + JsValueRef objects...`);
    const baseline = chakraUtil.getHandleTableStats();

    let finalizedCount = 0;
    const registry = new FinalizationRegistry(() => {
        finalizedCount++;
    });

    const thunks = new Array(count);
    const weakRefs = new Array(count);
    const refObjects = new Array(count);

    populateBatch(count, roundNum, thunks, weakRefs, registry, refObjects);

    // Verify all pinned slots accounted for
    const afterCreate = chakraUtil.getHandleTableStats();
    assert.strictEqual(
        afterCreate.pinnedObjectSlots,
        baseline.pinnedObjectSlots + count,
        `Expected ${count} new pinned slots`,
    );

    // Force minor + full GC while all thunks and refObjects are live
    forceFullGc();
    // Drop ephemeral refObjects so GC moves/collects them while thunks stay alive
    refObjects.length = 0;
    forceFullGc();

    // Also pass fresh objects through echoRef AFTER GC
    for (let i = 0; i < 1000; i++) {
        const fresh = { fresh: i, arr: [i, i + 1] };
        assert.strictEqual(echoRef(fresh), fresh);
    }

    // Call ALL `count` thunks from native and verify exact outputs
    for (let i = 0; i < count; i++) {
        const got = callThunk(thunks[i], 7);
        const expected = i * 3 + 7 + roundNum;
        if (got !== expected) {
            throw new Error(`Round ${roundNum} pre-release thunk[${i}] returned ${got}, expected ${expected}`);
        }
    }

    // Release first half
    const half = count >> 1;
    for (let i = 0; i < half; i++) {
        assert.strictEqual(makefunc.npRelease(thunks[i]), true);
        thunks[i] = null;
    }

    const afterHalfRelease = chakraUtil.getHandleTableStats();
    assert.strictEqual(
        afterHalfRelease.pinnedObjectSlots,
        baseline.pinnedObjectSlots + (count - half),
        "pinnedObjectSlots must decrease by exactly half after npRelease",
    );

    // Force full GC across event loop turns and verify released callbacks are REALLY collected
    await flushGcTurns(8);

    let aliveReleased = 0;
    for (let i = 0; i < half; i++) {
        if (weakRefs[i].deref() !== undefined) aliveReleased++;
    }
    let aliveKept = 0;
    for (let i = half; i < count; i++) {
        if (weakRefs[i].deref() !== undefined) aliveKept++;
    }

    console.log(
        `[05-gc-stress] Round ${roundNum}: released=${half}, collectedWeakRef=${half - aliveReleased}, ` +
        `finalized=${finalizedCount}, keptAlive=${aliveKept}/${count - half}`,
    );

    assert.strictEqual(aliveReleased, 0, `Expected all ${half} released callbacks to be GC'd, ${aliveReleased} still alive`);
    assert.strictEqual(finalizedCount, half, `Expected FinalizationRegistry to fire ${half} times, got ${finalizedCount}`);
    assert.strictEqual(aliveKept, count - half, "All kept callbacks must still be alive");

    // Verify all remaining `count - half` thunks STILL execute cleanly from native!
    for (let i = half; i < count; i++) {
        const got = callThunk(thunks[i], 13);
        const expected = i * 3 + 13 + roundNum;
        if (got !== expected) {
            throw new Error(`Round ${roundNum} post-GC kept thunk[${i}] returned ${got}, expected ${expected}`);
        }
    }

    // Release second half
    for (let i = half; i < count; i++) {
        assert.strictEqual(makefunc.npRelease(thunks[i]), true);
        thunks[i] = null;
    }
    await flushGcTurns(8);

    let aliveAll = 0;
    const aliveIndices = [];
    for (let i = 0; i < count; i++) {
        if (weakRefs[i].deref() !== undefined) {
            aliveAll++;
            if (aliveIndices.length < 10) aliveIndices.push(i);
        }
    }
    assert.strictEqual(aliveAll, 0, `Expected all ${count} callbacks GC'd after full release, ${aliveAll} still alive (indices: ${aliveIndices.join(",")})`);
    assert.strictEqual(finalizedCount, count, `Expected ${count} total finalizations, got ${finalizedCount}`);

    const afterAllRelease = chakraUtil.getHandleTableStats();
    assert.strictEqual(
        afterAllRelease.pinnedObjectSlots,
        baseline.pinnedObjectSlots,
        "pinnedObjectSlots must return to baseline after full release",
    );
    console.log(`[05-gc-stress] Round ${roundNum} stats:`, afterAllRelease);
    keepAlive(registry);
    return afterAllRelease;
}

async function main() {
    const stats1 = await runRound(1, 10000);
    const stats2 = await runRound(2, 10000);
    // Verify slot reuse: totalSlots after round 2 should stay bounded (reusing round 1's freed slots, not doubling!)
    assert.ok(
        stats2.totalSlots <= stats1.totalSlots + 64,
        `HandleTable slots should be reused across rounds (r1=${stats1.totalSlots}, r2=${stats2.totalSlots})`,
    );
    console.log("[05-gc-stress] ALL PASSED!");
}

main().catch((err) => {
    console.error("[05-gc-stress] FAILED:", err);
    process.exit(1);
});
