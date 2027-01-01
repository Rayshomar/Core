import {bytes, hex, load, verify} from "./release.mjs";

async function json(path, body) {
    const response = await fetch(path, body && {
        method:"POST", headers:{"content-type":"application/json"}, body:JSON.stringify(body)
    });
    if (!response.ok) throw new Error(path + " failed (" + response.status + ")");
    return response.json();
}

self.onmessage = async ({data: {token, pass, saved, choice}}) => {
    let key;
    try {
        if (!crossOriginIsolated) throw new Error("Missing isolation headers");
        const board = token ? null : await json("/inputs", {credential:saved.credential});
        const release = await verify(await json("/v1/wasm/manifest"), board);
        const signing = await load(release, "signing");
        if (token) {
            const ctx = await json("/v1/registration/context", {token});
            if (ctx.role !== "voter") throw new Error("A voter token is required");
            const pair = signing.generate_keypair("p256","voter",pass);
            key = signing.SigningKey.unlock(pair.sealed_ssk,pass);
            const digest = signing.registration_message(bytes(ctx.core_instance_id), ctx.election_id,
                ctx.attempt_no, ctx.external_id, "p256", pair.spk);
            const credential = hex(pair.spk);
            await json("/v1/registration", {token, kind:"p256", credential, pop:hex(key.prove_possession(digest))});
            return postMessage({saved:{credential, sealed:hex(pair.sealed_ssk)}});
        }
        key = signing.SigningKey.unlock(bytes(saved.sealed),pass);
        const api = await load(release, "encryption");
        const voter = {kind:1, credential:bytes(saved.credential), weight:BigInt(board.weight),
            merkle_proof:board.proof.map(bytes)};
        const params = bytes(board.params), ek = bytes(board.ek), crs = bytes(board.crs);
        api.check_context(board.context, params, ek, crs);
        api.validate_choices(params, voter.weight, [choice]);
        const leaf = api.voter_leaf(voter);
        postMessage({stage:"Generating a proof for " + board.name + "…"});
        const ballot = api.encrypt_ballot(board.context, params, ek, crs, leaf, voter.weight,[choice]);
        const signed = api.no_chain_submission(board.attempt, voter, ballot.ct, d => key.sign(d));
        const commitment = {attempt:board.attempt, leaf:hex(leaf), payload_hash:hex(ballot.payload_hash)};
        // [CO-21] Persist the lookup data before sending a ballot.
        postMessage({commitment});
        self.onmessage = async () => {
            try {
                const receipt = await json("/ballots",signed);
                postMessage({receipt:{...commitment,...receipt}});
            } catch (error) { postMessage({error:String(error)}); }
        };
    } catch (error) {
        postMessage({error:String(error)});
    } finally {
        pass.fill(0);
        key?.free();
    }
};
