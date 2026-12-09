"use strict";

// The node.js that the core embeds, and where its files go. Used by fetch-node.js and build-node.js.

const path = require("path");

const nodeVersion = "v26.15.0";
const rootDir = path.resolve(__dirname, "..");
const targetDir = path.join(rootDir, "third_party", `node-${nodeVersion}`);

module.exports = {
    nodeVersion,
    rootDir,
    targetDir,
    // The headers archive that nodejs.org publishes for the release, with its SHA-256 from SHASUMS256.txt.
    headers: {
        url: `https://nodejs.org/dist/${nodeVersion}/node-${nodeVersion}-headers.tar.gz`,
        sha256: "2c0357e2b36e35b7c4cab98da6c09e21765c83165da7842faedc7bb09133b176",
    },
    // nodejs.org publishes no shared library for Windows: build-node.js builds libnode.dll and
    // libnode.lib from the source of this tag and puts them here.
    sourceRepo: "https://github.com/nodejs/node.git",
    libnodeDll: path.join(targetDir, "libnode.dll"),
    libnodeLib: path.join(targetDir, "lib", "libnode.lib"),
    nodeH: path.join(targetDir, "include", "node", "node.h"),
};
