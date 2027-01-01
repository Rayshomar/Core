// [BS-01] [BT-04] [BT-05] [CO-04] [BS-02] Use the public JS API with the test election.
export function checkBindings(api, {context, params, ek, crs}, leaf, ballot) {
    function rejects(fn, code) {
        try { fn(); } catch (error) {
            if (error instanceof Error && error.code === code) return;
            throw error;
        }
        throw new Error("Expected " + code);
    }
    for (const field of ["params_hash", "ek_hash", "crs_hash"]) {
        const changed = {...context, [field]: "0x" + "00".repeat(32)};
        rejects(() => api.check_context(changed, params, ek, crs), "HASH_MISMATCH");
        rejects(() => api.encrypt_ballot(changed, params, ek, crs, leaf, 1n, [0]), "HASH_MISMATCH");
    }
    for (const choices of [[], [2], [0, 1], [-1], [0.5], [65536]]) {
        rejects(() => api.validate_choices(params, 1n, choices), "INVALID_CHOICES");
        rejects(() => api.encrypt_ballot(context, params, ek, crs, leaf, 1n, choices), "INVALID_CHOICES");
    }
    if (!(ballot.ct instanceof Uint8Array && ballot.payload_hash instanceof Uint8Array))
        throw new Error("Expected typed ciphertext and digest");
    const hash = ballot.payload_hash;
    const other = hash.slice();
    other[0] ^= 1;
    const record = {leaf, payload_hash: hash};
    if (api.check_inclusion(leaf, hash, []) !== "missing" ||
        api.check_inclusion(leaf, other, [record]) !== "mismatch" ||
        api.check_inclusion(leaf, hash, [record]) !== "included")
        throw new Error("Inclusion did not match the board");
}
