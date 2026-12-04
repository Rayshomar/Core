//! Native development decryption ([KG-14], [TD-01]).
//!
//! The dealer backend supplies the operations so its share encoding, field arithmetic and
//! client key recovery can stay together.

pub use dkg::insecure_dev::decryption::{
    Error, Partial, Tally, combine, partial_decrypt, verify_partial,
};
