//! Authentication (`src/Design.md` §3): Main API Bearer tokens ([`main_api`]). Short-lived voter
//! API keys and one-time registration tokens come with the tasks that issue them.

pub mod main_api;

pub use main_api::{MainApiAuth, MainApiCaller};
