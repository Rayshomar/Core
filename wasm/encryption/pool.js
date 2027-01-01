// [CO-01] Call once per proof worker. Keep synchronous TFHE work off the UI thread.
export async function preparePool(mode) {
    if (mode === "isolated") {
        if (!crossOriginIsolated) throw new Error("Missing COOP/COEP headers");
    } else if (mode === "coordinator") {
        const api = await import("./coordinator/encryption.js");
        await api.default();
        await api.register_coordinator();
    } else {
        throw new Error("Unknown pool mode");
    }
}

export async function startPool(mode, threads) {
    if (!Number.isInteger(threads) || threads < 1 || threads > 8) throw new Error("Invalid pool size");
    const api = mode === "isolated" ? await import("./isolated/encryption.js")
                                    : await import("./coordinator/encryption.js");
    await api.default();
    if (mode === "isolated") await api.initThreadPool(threads);
    else await api.init_worker_pool(threads);
    return api;
}
