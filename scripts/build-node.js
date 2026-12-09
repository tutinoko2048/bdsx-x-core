"use strict";

// Builds node.js v26.15.0 as a shared library from its source and puts libnode.dll and
// lib/libnode.lib into third_party/node-v26.15.0. nodejs.org publishes no such library for Windows.
//
//   node scripts/build-node.js [--src <dir>] [vcbuild options...]
//
// Needed besides what the core needs: the "C++ Clang tools for Windows" of Visual Studio 2022 17.14
// or 2026 (node.js 24 and newer build only with ClangCL), Python 3, and Rust (cargo and rustc 1.86
// or newer, for Temporal). The build takes about an hour and some 20 GB.
//
// The source goes to third_party/node-src unless --src says otherwise. Use a short path such as
// C:\nb\node: the build writes paths that become too long for Windows below a deep folder.
// OpenSSL is built without its assembly, so NASM is not needed (pass "openssl-asm" to keep it).

const { spawnSync } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const dist = require("./node-dist");

const maxSourcePathLength = 40;

// The Rust standard library in node_crates.lib calls WaitOnAddress, WakeByAddressSingle and
// WakeByAddressAll. With the Clang 19 of Visual Studio 2022 the link of mksnapshot fails on them
// ("undefined symbol"), because node.js names only ntdll and userenv for its Rust part.
// synchronization.lib has them; the linker takes further inputs from the LINK variable.
function buildEnv() {
    const env = { ...process.env };
    env.LINK = [env.LINK, "synchronization.lib"].filter(Boolean).join(" ");
    return env;
}

function run(cmd, args, cwd) {
    console.log(`[build:node] ${cmd} ${args.join(" ")}`);
    const res = spawnSync(cmd, args, { cwd, stdio: "inherit", windowsHide: true, env: buildEnv() });
    if (res.error) throw res.error;
    if (res.status !== 0) throw new Error(`${cmd} failed with exit code ${res.status}`);
}

function sha256File(filePath) {
    return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function parseArgs(argv) {
    let src = path.join(dist.rootDir, "third_party", "node-src");
    let srcGiven = false;
    let asm = false;
    const extra = [];
    for (let i = 0; i < argv.length; i++) {
        if (argv[i] === "--src") {
            src = path.resolve(argv[++i]);
            srcGiven = true;
        } else if (argv[i] === "openssl-asm") {
            asm = true;
        } else {
            extra.push(argv[i]);
        }
    }
    return { src, srcGiven, asm, extra };
}

function main() {
    const { src, srcGiven, asm, extra } = parseArgs(process.argv.slice(2));
    if (src.length > maxSourcePathLength) {
        throw new Error(
            `The source path ${src} is ${src.length} characters long; the build fails below such a deep folder.\n` +
                `Give a shorter one (at most ${maxSourcePathLength}), for example: npm run build:node -- --src C:\\nb\\node` +
                (srcGiven ? "" : "\n(the default is third_party/node-src)"),
        );
    }

    if (!fs.existsSync(path.join(src, "vcbuild.bat"))) {
        fs.mkdirSync(path.dirname(src), { recursive: true });
        run("git", ["-c", "core.longpaths=true", "clone", "--depth", "1", "--branch", dist.nodeVersion, dist.sourceRepo, src], dist.rootDir);
    }
    const tag = spawnSync("git", ["describe", "--tags", "--exact-match", "HEAD"], { cwd: src, encoding: "utf8" });
    if (tag.status !== 0 || tag.stdout.trim() !== dist.nodeVersion) {
        throw new Error(`${src} is not checked out at ${dist.nodeVersion} (git describe: ${(tag.stdout || tag.stderr).trim()})`);
    }

    const vcbuildArgs = ["release", "x64", "dll", "no-cctest", ...(asm ? [] : ["openssl-no-asm"]), ...extra];
    // By its full path: cmd does not look in the current folder when NoDefaultCurrentDirectoryInExePath is set.
    run("cmd.exe", ["/d", "/c", path.join(src, "vcbuild.bat"), ...vcbuildArgs], src);

    const outDir = path.join(src, "out", "Release");
    const builtDll = path.join(outDir, "libnode.dll");
    const builtLib = path.join(outDir, "libnode.lib");
    for (const p of [builtDll, builtLib]) {
        if (!fs.existsSync(p)) throw new Error(`The build did not produce ${p}`);
    }
    fs.mkdirSync(path.dirname(dist.libnodeLib), { recursive: true });
    fs.copyFileSync(builtDll, dist.libnodeDll);
    fs.copyFileSync(builtLib, dist.libnodeLib);
    console.log(`[build:node] ${path.relative(dist.rootDir, dist.libnodeDll)} SHA-256: ${sha256File(dist.libnodeDll)}`);
    console.log(`[build:node] ${path.relative(dist.rootDir, dist.libnodeLib)} SHA-256: ${sha256File(dist.libnodeLib)}`);
}

try {
    main();
} catch (err) {
    console.error("[build:node] FAILED:", err.message);
    process.exit(1);
}
