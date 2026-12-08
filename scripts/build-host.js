"use strict";

const { spawnSync } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const isRelease = process.argv.includes("--release");
const rootDir = path.resolve(__dirname, "..");
const hostSrcDir = path.join(rootDir, "host");
const buildHostDir = path.join(rootDir, isRelease ? "build-release" : "build-host");
const releaseDir = path.join(buildHostDir, "Release");
const runDir = path.join(buildHostDir, "run");
const distDir = path.join(rootDir, isRelease ? "dist-release" : "dist");
const nodeLibDir = path.join(rootDir, "third_party", "node-v26.14.0");
// compiled from ts/bdsx/installer/packsymbols.ts, a copy of the one in the bdsx-x project
const packSymbolsPath = path.join(rootDir, "ts", "bdsx", "installer", "packsymbols.js");
const logPrefix = isRelease ? "[build:release]" : "[build:host]";

function sha256File(filePath) {
    const hash = crypto.createHash("sha256");
    hash.update(fs.readFileSync(filePath));
    return hash.digest("hex");
}

function run(cmd, args, label, cwd = rootDir) {
    console.log(`${logPrefix} ${label}: ${cmd} ${args.join(" ")}`);
    const res = spawnSync(cmd, args, {
        cwd,
        stdio: "inherit",
        windowsHide: true,
    });
    if (res.error) {
        console.error(`${logPrefix} Failed to launch ${label}:`, res.error);
        process.exit(1);
    }
    if (res.status !== 0) {
        console.error(`${logPrefix} ${label} failed with exit code ${res.status}`);
        process.exit(res.status || 1);
    }
}

function parseStandinMap(mapPath) {
    const text = fs.readFileSync(mapPath, "utf8");
    const baseMatch = text.match(/Preferred load address is\s+([0-9a-fA-F]+)/);
    const preferredBase = baseMatch ? BigInt("0x" + baseMatch[1]) : 0x140000000n;

    const symbols = new Map();
    const rx = /^\s*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+(\S+)\s+([0-9a-fA-F]{16})\s+f\s+/gm;
    let m;
    while ((m = rx.exec(text)) !== null) {
        const name = m[1];
        if (name === "main" || name.startsWith("standin_")) {
            const addr = BigInt("0x" + m[2]);
            const rva = Number(addr - preferredBase);
            if (rva > 0 && !symbols.has(name)) {
                symbols.set(name, rva);
            }
        }
    }

    const required = [
        "main",
        "standin_game_thread_proc",
        "standin_game_thread_body",
        "standin_on_tick",
        "standin_sleep_until",
        "standin_worker_callback",
        "standin_mixed_fn",
        "standin_crash_now",
        "standin_request_tick_crash",
        "standin_request_stop",
        "standin_trigger_worker",
        "standin_get_worker_done_seq",
        "standin_get_worker_last_result",
        "standin_get_tick_count",
        "standin_get_game_thread_id",
        "standin_get_console_line_count",
        "standin_get_last_console_line",
        "standin_udp_open",
        "standin_udp_close",
        "standin_udp_get_recv_count",
        "standin_udp_get_blocked_count",
        "standin_udp_get_send_blocked_count",
    ];
    for (const sym of required) {
        if (!symbols.has(sym)) {
            throw new Error(`Required symbol "${sym}" not found in ${mapPath}`);
        }
    }

    return Array.from(symbols.entries())
        .sort((a, b) => a[0].localeCompare(b[0]))
        .map(([name, rva]) => ({ name, rva }));
}

async function main() {
    const nodeExe = process.execPath;
    const tscJs = path.join(rootDir, "node_modules", "typescript", "bin", "tsc");

    // 1. Ensure Phase 1 TypeScript + asmcode.js is built (and keep standalone .node valid)
    const asmJs = path.join(rootDir, "ts", "bdsx", "asm", "asmcode.js");
    if (!fs.existsSync(asmJs)) {
        run(nodeExe, [path.join("scripts", "build.js")], "phase 1 build bootstrap");
    }

    if (isRelease) {
        // Release build: separate build-release/ dir with BDSX_RELEASE_BUILD=ON
        // (omits test_helpers.cpp and __hostDiagnostics; cgate.bdsxCoreVersion === "2.0.1").
        const cacheFile = path.join(buildHostDir, "CMakeCache.txt");
        if (!fs.existsSync(cacheFile)) {
            run(
                "cmake",
                [
                    "-S",
                    "host",
                    "-B",
                    "build-release",
                    "-G",
                    "Visual Studio 17 2022",
                    "-A",
                    "x64",
                    "-DBDSX_RELEASE_BUILD=ON",
                ],
                "cmake configure release",
            );
        }
        run(
            "cmake",
            ["--build", "build-release", "--config", "Release", "--target", "VCRUNTIME140_1", "bdsx_core"],
            "cmake build Release (BDSX_RELEASE_BUILD=ON)",
        );

        fs.mkdirSync(distDir, { recursive: true });
        const releaseFiles = [
            [path.join(releaseDir, "VCRUNTIME140_1.dll"), "VCRUNTIME140_1.dll"],
            [path.join(releaseDir, "bdsx_core.dll"), "bdsx_core.dll"],
            [path.join(nodeLibDir, "libnode.dll"), "libnode.dll"],
        ];
        const stagedPaths = [];
        for (const [src, name] of releaseFiles) {
            if (!fs.existsSync(src)) {
                throw new Error(`Missing release build artifact: ${src}`);
            }
            const dst = path.join(distDir, name);
            fs.copyFileSync(src, dst);
            stagedPaths.push(dst);
        }

        const zipPath = path.join(distDir, "bdsx-core-2.0.1.zip");
        if (fs.existsSync(zipPath)) fs.unlinkSync(zipPath);
        const psPaths = stagedPaths.map((p) => `'${p.replace(/'/g, "''")}'`).join(",");
        run(
            "powershell",
            [
                "-NoProfile",
                "-Command",
                `Compress-Archive -LiteralPath ${psPaths} -DestinationPath '${zipPath.replace(/'/g, "''")}' -Force`,
            ],
            "package bdsx-core-2.0.1.zip",
        );

        console.log(`${logPrefix} Release artifacts (size and SHA-256):`);
        for (const p of [...stagedPaths, zipPath]) {
            const stat = fs.statSync(p);
            console.log(`  ${path.basename(p).padEnd(24)} ${String(stat.size).padStart(12)} bytes  SHA-256: ${sha256File(p)}`);
        }
        console.log(`${logPrefix} Release build succeeded.`);
        return;
    }

    // 2. Configure & build host CMake targets (VCRUNTIME140_1.dll, bdsx_core.dll, standin_server.exe)
    const cacheFile = path.join(buildHostDir, "CMakeCache.txt");
    if (!fs.existsSync(cacheFile)) {
        run("cmake", ["-S", "host", "-B", "build-host", "-G", "Visual Studio 17 2022", "-A", "x64"], "cmake configure");
    }
    run("cmake", ["--build", "build-host", "--config", "Release"], "cmake build Release");

    // 3. Stage stand-in runtime directory (build-host/run)
    fs.mkdirSync(runDir, { recursive: true });
    const stageCopies = [
        [path.join(releaseDir, "standin_server.exe"), path.join(runDir, "standin_server.exe")],
        [path.join(releaseDir, "VCRUNTIME140_1.dll"), path.join(runDir, "VCRUNTIME140_1.dll")],
        [path.join(releaseDir, "bdsx_core.dll"), path.join(runDir, "bdsx_core.dll")],
        [path.join(releaseDir, "bdsx_core.pdb"), path.join(runDir, "bdsx_core.pdb")],
        [path.join(releaseDir, "standin_server.pdb"), path.join(runDir, "standin_server.pdb")],
        [path.join(nodeLibDir, "libnode.dll"), path.join(runDir, "libnode.dll")],
        ["C:\\Windows\\System32\\VCRUNTIME140_1.dll", path.join(runDir, "VCRUNTIME140_1_.dll")],
    ];
    for (const [src, dst] of stageCopies) {
        if (!fs.existsSync(src)) {
            if (src.endsWith(".pdb")) continue;
            throw new Error(`Missing build artifact: ${src}`);
        }
        fs.copyFileSync(src, dst);
    }

    // 4. Generate pdbcache.bin for the stand-in server the way the bdsx-x installer does for the real one
    if (!fs.existsSync(packSymbolsPath)) {
        run(nodeExe, [tscJs, "-p", "tsconfig.json"], "tsc ts/bdsx");
    }
    const { packSymbols, identifyExecutable, validateCacheMain } = require(packSymbolsPath);
    const exePath = path.join(runDir, "standin_server.exe");
    const mapPath = path.join(releaseDir, "standin_server.map");
    const manifestPath = path.join(runDir, "standin_manifest.json");
    const pdbcachePath = path.join(runDir, "pdbcache.bin");

    const symbols = parseStandinMap(mapPath);
    const exeInfo = await identifyExecutable(exePath);
    const manifest = {
        executableSha256: exeInfo.sha256,
        symbols,
    };
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
    const count = await packSymbols(manifestPath, exePath, pdbcachePath);
    validateCacheMain(pdbcachePath, exeInfo.md5.toString("hex"), exeInfo.sizeOfImage);
    console.log(
        `[build:host] Generated pdbcache.bin (${count} symbols, md5=${exeInfo.md5.toString("hex")}, mainRva=0x${symbols.find((s) => s.name === "main").rva.toString(16)})`,
    );

    // 5. Assemble dist/ with the exact files Phase 3 copies beside bedrock_server.exe
    fs.mkdirSync(distDir, { recursive: true });
    for (const [src, name] of [
        [path.join(releaseDir, "VCRUNTIME140_1.dll"), "VCRUNTIME140_1.dll"],
        [path.join(releaseDir, "bdsx_core.dll"), "bdsx_core.dll"],
        [path.join(nodeLibDir, "libnode.dll"), "libnode.dll"],
    ]) {
        fs.copyFileSync(src, path.join(distDir, name));
    }
    fs.writeFileSync(
        path.join(distDir, "README.txt"),
        [
            "BDSX Core on V8 (Phase 2a) — Phase 3 Deployment Files",
            "",
            "To deploy next to bedrock_server.exe:",
            "1. Rename bedrock_server's existing VCRUNTIME140_1.dll to VCRUNTIME140_1_.dll",
            "   (or copy C:\\Windows\\System32\\VCRUNTIME140_1.dll as VCRUNTIME140_1_.dll).",
            "2. Copy these 3 files next to bedrock_server.exe:",
            "   - VCRUNTIME140_1.dll  (pure-Win32 proxy DLL + main hook + export forwarders)",
            "   - bdsx_core.dll       (Node-API core + Node v26.14.0 embedder)",
            "   - libnode.dll         (Node v26.14.0 shared library built by npm run build:node)",
            "3. Ensure pdbcache.bin (generated for the target exe with main RVA) sits next to the exe.",
            "",
        ].join("\r\n"),
    );

    // 6. Compile TypeScript (ts/bdsx + ts-host)
    run(nodeExe, [tscJs, "-p", "tsconfig.json"], "tsc ts/bdsx");
    run(nodeExe, [tscJs, "-p", "tsconfig.host.json"], "tsc ts-host");

    console.log("[build:host] All host build steps succeeded.");
}

main().catch((err) => {
    console.error("[build:host] FAILED:", err);
    process.exit(1);
});
