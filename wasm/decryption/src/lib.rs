//! The `decryption` WASM module (client-side crypto). Design: `wasm/Design.md`.

#[cfg(all(feature = "insecure-dev", not(target_arch = "wasm32")))]
pub mod insecure_dev;
