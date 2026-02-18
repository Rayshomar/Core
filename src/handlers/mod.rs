pub mod computation;
pub mod election;
pub mod query;
pub mod vote;

pub use computation::{calc_sum, decrypt_sum};
pub use election::init_key_gen;
pub use query::{get_keys, get_result};
pub use vote::verify_vote;
