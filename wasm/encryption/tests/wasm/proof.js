import {startPool} from "/encryption/pool.js";
import init, {generate_keypair, SigningKey} from "/signing/web/signing.js";
import {checkBindings} from "./conformance.js";

const bytes = hex => Uint8Array.fromHex(hex.slice(2));

self.onmessage = async ({data: mode}) => {
    const pass = crypto.getRandomValues(new Uint8Array(32));
    let key;
    try {
        const api = await startPool(mode, 2);
        postMessage({stage: "Loading the test election…"});
        const fixture = await (await fetch("/fixture.json")).json();
        for (const name of ["params", "ek", "crs"]) fixture[name] = bytes(fixture[name]);
        const {context, params, ek, crs} = fixture;
        await init();
        const pair = generate_keypair("p256", "voter", pass);
        key = SigningKey.unlock(pair.sealed_ssk, pass);
        const voter = {kind: 1, credential: pair.spk, weight: 1n, merkle_proof: []};
        const leaf = api.voter_leaf(voter);
        postMessage({stage: "Checking election inputs…"});
        api.check_context(context, params, ek, crs);
        api.validate_choices(params, voter.weight, [1]);
        postMessage({stage: "Encrypting and generating the proof…"});
        const start = performance.now();
        const ballot = api.encrypt_ballot(context, params, ek, crs, leaf, voter.weight, [1]);
        const ms = Math.round(performance.now() - start);
        postMessage({stage: "Checking invalid inputs and inclusion…"});
        checkBindings(api, fixture, leaf, ballot);
        const request = api.no_chain_submission(fixture.attempt, voter, ballot.ct, digest => key.sign(digest));
        postMessage({ms, request});
    } catch (error) {
        postMessage({error: String(error) + " " + error.stack});
    } finally {
        pass.fill(0);
        key?.free();
    }
};
