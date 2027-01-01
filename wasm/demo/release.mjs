// [CO-02] [CO-03] Trust exactly the public development key in this no-chain demo.
const dev = "197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d61";
export function bytes(hex) {
    const raw = hex.replace(/^0x/, "");
    if (!raw.length || raw.length % 2 || /[^0-9a-f]/.test(raw)) throw new Error("Invalid hex");
    if (Uint8Array.fromHex) return Uint8Array.fromHex(raw);
    const result = new Uint8Array(raw.length / 2);
    for (let i = 0; i < result.length; i++) result[i] = parseInt(raw.slice(i * 2, i * 2 + 2), 16);
    return result;
}
export const hex = data => "0x" + Array.from(data, x => x.toString(16).padStart(2,"0")).join("");

export async function verify({manifest, signatures}, board) {
    // [DF-10] Sort every object, preserving array order and signing all fields.
    const canonical = JSON.stringify(manifest, (_, v) =>
        v && typeof v === "object" && !Array.isArray(v)
            ? Object.fromEntries(Object.keys(v).sort().map(k => [k,v[k]])) : v);
    const message = new TextEncoder().encode(canonical);
    const key = await crypto.subtle.importKey("raw", bytes(dev), "Ed25519", false, ["verify"]);
    if (!await crypto.subtle.verify("Ed25519", key, bytes(signatures[0]), message)) {
        throw new Error("Untrusted development manifest");
    }
    const pins = new Map(manifest.artifacts.map(a => [a.name, "0x" + a.sha256]));
    if (pins.size !== manifest.artifacts.length || manifest.protocol_version !== "v1" ||
        manifest.tfhe_version !== "1.8.1" || !manifest.backend_ids.includes("insecure-dev/v1")) {
        throw new Error("Unsupported release");
    }
    if (board) {
        const frozen = new Map(board.pins.map(p => [p.name, p.digest]));
        if (board.protocol !== manifest.protocol_version || board.tfhe !== manifest.tfhe_version ||
            board.backend !== "insecure-dev/v1" || frozen.size !== board.pins.length ||
            frozen.size !== pins.size || [...pins].some(([n,d]) => frozen.get(n) !== d)) {
            throw new Error("Signed board and release disagree");
        }
        return {version: manifest.version, pins: frozen};
    }
    return {version: manifest.version, pins}; // Registration precedes Starting.
}

async function sri({version, pins}, name) {
    const digest = pins.get(name);
    if (!digest) throw new Error("Missing artifact " + name);
    const integrity = "sha256-" + btoa(String.fromCharCode(...bytes(digest)));
    const url = "/v1/wasm/" + name.replace("/", "/" + version + "/");
    const response = await fetch(url, {integrity, redirect: "error"});
    if (!response.ok) throw new Error("Unavailable artifact " + name);
    return response;
}

const script = text => URL.createObjectURL(new Blob([text], {type:"text/javascript"}));

// Import only SRI-checked bytes. The isolated Rayon helper self-spawns from its own blob URL.
export async function load(release, module) {
    const dir = module === "signing" ? "signing/web/" : "encryption/isolated/";
    const base = dir + module;
    let glue = await (await sri(release, base + ".js")).text();
    if (module === "encryption") {
        const helper = glue.match(/from '(\.\/snippets\/[^']+\/workerHelpers\.no-bundler\.js)'/);
        if (!helper) throw new Error("Unexpected worker bindings");
        const source = await (await sri(release, dir + helper[1].slice(2))).text();
        glue = glue.replace(helper[1], script(source));
    }
    const wasm = await (await sri(release, base + "_bg.wasm")).arrayBuffer();
    const api = await import(script(glue));
    await api.default({module_or_path: wasm});
    if (module === "encryption") await api.initThreadPool(2);
    return api;
}
