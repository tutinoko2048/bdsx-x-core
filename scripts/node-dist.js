"use strict";

// The node.js that the core embeds, and where its files go. Used by fetch-node.js and build-node.js.

const path = require("path");

const nodeVersion = "v26.14.0";
const rootDir = path.resolve(__dirname, "..");
const targetDir = path.join(rootDir, "third_party", `node-${nodeVersion}`);

module.exports = {
    nodeVersion,
    rootDir,
    targetDir,
    // The headers archive that nodejs.org publishes for the release, with its SHA-256 from SHASUMS256.txt.
    headers: {
        url: `https://nodejs.org/dist/${nodeVersion}/node-${nodeVersion}-headers.tar.gz`,
        sha256: "4178c388b5f090b25a5006ac6ed2896924711df7781c10ef853479549d654a48",
    },
    // nodejs.org publishes no shared library for Windows: build-node.js builds libnode.dll and
    // libnode.lib from the source of this tag and puts them here.
    sourceRepo: "https://github.com/nodejs/node.git",
    libnodeDll: path.join(targetDir, "libnode.dll"),
    libnodeLib: path.join(targetDir, "lib", "libnode.lib"),
    nodeH: path.join(targetDir, "include", "node", "node.h"),
};
