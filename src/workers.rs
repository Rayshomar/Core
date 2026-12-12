//! Background workers (`src/Design.md` §6). Built: the [`scheduler`].

pub mod scheduler;
#[cfg(all(not(target_arch = "wasm32"), feature = "insecure-dev"))]
pub mod verifier;
