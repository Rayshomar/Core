// [CO-02] [CO-03] Check a real signed development build, including the nested worker.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {createHash} from "node:crypto";
import test from "node:test";
import {bytes, verify} from "./release.mjs";

const read = name => readFileSync("wasm-dist/" + name);
const manifest = JSON.parse(read("manifest.json"));
const signatures = JSON.parse(read("manifest.sig"));
const envelope = {manifest, signatures};
const board = {
    backend:"insecure-dev/v1", protocol:"v1", tfhe:"1.8.1",
    pins:manifest.artifacts.map(({name, size}) => {
        const file = read(name);
        assert.equal(file.length, size);
        return {name, digest:"0x" + createHash("sha256").update(file).digest("hex")};
    })
};

test("decode large public proof inputs without recursion", () => {
    assert.equal(bytes("0x" + "ab".repeat(1 << 20)).length, 1 << 20);
    assert.throws(() => bytes("0x123"));
    assert.throws(() => bytes("0xgg"));
});

test("registration and voting use the signed JS, helper and WASM digests", async () => {
    const before = await verify(envelope);
    const frozen = await verify(envelope,board);
    assert.deepEqual(frozen,before);
    assert.ok(frozen.pins.has("signing/web/signing.js"));
    assert.ok(frozen.pins.has("encryption/isolated/encryption_bg.wasm"));
    assert.ok([...frozen.pins.keys()].some(n => n.endsWith("/workerHelpers.no-bundler.js")));
});

test("reject a changed release, wrong backend, missing, duplicate or altered pins", async () => {
    await assert.rejects(verify({manifest:{...manifest, version:"changed-" + manifest.version},signatures}));
    await assert.rejects(verify({manifest:{...manifest, unexpected:true},signatures}));
    await assert.rejects(verify(envelope,{...board,backend:"other"}));
    const [first,...rest] = board.pins;
    for (const pins of [rest,[first,...board.pins],[{...first,digest:"0x00"},...rest]]) {
        await assert.rejects(verify(envelope,{...board,pins}));
    }
});
