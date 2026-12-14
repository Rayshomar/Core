//! Background workers (`src/Design.md` §6), including the scheduler and the no-chain verifier.

#[cfg(all(not(target_arch = "wasm32"), feature = "insecure-dev"))]
pub mod finishing;
pub mod scheduler;
#[cfg(all(not(target_arch = "wasm32"), feature = "insecure-dev"))]
pub mod verifier;
