"use strict";

// Prepares third_party/node-v26.14.0 for the host build:
//   include/node/   the headers archive of nodejs.org, checked against its SHA-256
//   lib/libnode.lib and libnode.dll   built from source by build-node.js (npm run build:node)
//
//   node scripts/fetch-node.js

const { spawnSync } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const https = require("https");
const path = require("path");
const dist = require("./node-dist");

const downloadDir = path.join(dist.targetDir, "_downloads");

function sha256File(filePath) {
    const hash = crypto.createHash("sha256");
    const fd = fs.openSync(filePath, "r");
    try {
        const buffer = Buffer.alloc(1 << 20);
        for (;;) {
            const n = fs.readSync(fd, buffer, 0, buffer.length, null);
            if (n === 0) break;
            hash.update(buffer.subarray(0, n));
        }
    } finally {
        fs.closeSync(fd);
    }
    return hash.digest("hex");
}

function download(url, dest, redirects = 0) {
    return new Promise((resolve, reject) => {
        https
            .get(url, (response) => {
                const status = response.statusCode;
                if (status >= 300 && status < 400 && response.headers.location) {
                    response.resume();
                    if (redirects >= 5) return reject(new Error(`Too many redirects for ${url}`));
                    return resolve(download(new URL(response.headers.location, url).href, dest, redirects + 1));
                }
                if (status !== 200) {
                    response.resume();
                    return reject(new Error(`${status} ${response.statusMessage} for ${url}`));
                }
                const file = fs.createWriteStream(dest);
                response.pipe(file);
                file.on("error", reject);
                file.on("close", resolve);
                response.on("error", reject);
            })
            .on("error", reject);
    });
}

async function fetchHeaders() {
    if (fs.existsSync(dist.nodeH)) return;
    fs.mkdirSync(downloadDir, { recursive: true });
    const archive = path.join(downloadDir, path.basename(dist.headers.url));
    if (!fs.existsSync(archive) || sha256File(archive) !== dist.headers.sha256) {
        console.log(`[fetch:node] downloading ${dist.headers.url}`);
        await download(dist.headers.url, archive);
    }
    const actual = sha256File(archive);
    if (actual !== dist.headers.sha256) {
        throw new Error(`${archive} is not the expected file\nSHA-256 expected: ${dist.headers.sha256}\nSHA-256 received: ${actual}`);
    }
    // The archive holds node-v26.14.0/include/node/...
    const tar = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "tar.exe");
    const res = spawnSync(tar, ["-xzf", archive, "-C", dist.targetDir, "--strip-components=1", `node-${dist.nodeVersion}/include`], {
        stdio: "inherit",
        windowsHide: true,
    });
    if (res.error) throw res.error;
    if (res.status !== 0) throw new Error(`tar failed with exit code ${res.status}`);
    if (!fs.existsSync(dist.nodeH)) throw new Error(`${dist.nodeH} is missing after unpacking`);
}

async function main() {
    fs.mkdirSync(dist.targetDir, { recursive: true });
    await fetchHeaders();
    const missing = [dist.libnodeLib, dist.libnodeDll].filter((p) => !fs.existsSync(p));
    if (missing.length !== 0) {
        throw new Error(
            `${missing.map((p) => path.relative(dist.rootDir, p)).join(" and ")} missing.\n` +
                "nodejs.org publishes no shared library for Windows; build it with: npm run build:node",
        );
    }
    console.log(`[fetch:node] ${path.relative(dist.rootDir, dist.targetDir)} is ready (libnode.dll SHA-256: ${sha256File(dist.libnodeDll)})`);
}

main().catch((err) => {
    console.error("[fetch:node] FAILED:", err.message);
    process.exit(1);
});
