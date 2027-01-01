// DEVELOPMENT ONLY. Anyone can sign with this public test seed [DF-12].
import {createHash, createPrivateKey, sign} from "node:crypto";
import {readFileSync, readdirSync, writeFileSync} from "node:fs";
import {join} from "node:path";

const version = process.argv[2];
if (!version || !/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(version)) {
    throw new Error("Run node wasm/demo/sign.mjs <unique-dev-version> after scripts/wasm-build.sh");
}
const artifacts = [];
function collect(name) {
    for (const file of readdirSync(join("wasm-dist", name), {withFileTypes: true})) {
        const path = name + "/" + file.name;
        if (file.isDirectory()) collect(path);
        if (file.isFile() && /\.(js|wasm)$/.test(path)) {
            const bytes = readFileSync(join("wasm-dist", path));
            const sha256 = createHash("sha256").update(bytes).digest("hex");
            artifacts.push({name: path, sha256, size: bytes.length});
        }
    }
}
// The service worker is hosted at the origin root but indexed under encryption.
writeFileSync("wasm-dist/encryption/coordinator.js", readFileSync("wasm-dist/coordinator.js"));
for (const module of ["signing", "encryption", "dkg", "decryption"]) collect(module);
artifacts.sort((a,b) => a.name < b.name ? -1 : 1);
const manifest = Buffer.from(JSON.stringify({
    artifacts, backend_ids: ["insecure-dev/v1"], protocol_version: "v1", tfhe_version: "1.8.1", version
}));
const key = createPrivateKey({format:"der", type:"pkcs8",
    key: Buffer.from("302e020100300506032b657004220420" + "2a".repeat(32), "hex")});
writeFileSync("wasm-dist/manifest.json", manifest);
writeFileSync("wasm-dist/manifest.sig", JSON.stringify([sign(null, manifest, key).toString("hex")]));
