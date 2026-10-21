//! Credentials of `docs/protocols/eligibility.md` §1 and the SPK fingerprint authorities compare
//! before DKG round 0 ([KG-07], `docs/protocols/key-generation.md` §4).

use std::fmt::Write;

use alloy_primitives::{Bytes, keccak256};
use alloy_sol_types::{SolType, sol_data};

use crate::Error;
use crate::encoding::CredentialKind;
use crate::signature::{p256_key, verify_pop};

/// A credential: its kind and the value stored for it (eligibility §1, `wasm/Design.md` §3).
///
/// Only well-formed values are constructed: a P-256 key `x‖y` of 64 bytes with both coordinates
/// below *p* and the point on the curve (so not the point at infinity), or a non-zero 20-byte
/// address for kinds 2 and 3.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Credential {
    kind: CredentialKind,
    value: Bytes,
}

impl Credential {
    /// Checks `value` against `kind`; [`Error::InvalidCredential`] otherwise.
    pub fn new(kind: CredentialKind, value: &[u8]) -> Result<Self, Error> {
        let valid = match kind {
            CredentialKind::P256 => p256_key(value).is_some(),
            CredentialKind::Secp256k1 | CredentialKind::Eoa => {
                value.len() == 20 && value.iter().any(|&b| b != 0)
            }
        };
        if !valid {
            return Err(Error::InvalidCredential);
        }
        Ok(Self {
            kind,
            value: Bytes::copy_from_slice(value),
        })
    }

    /// The kind.
    pub fn kind(&self) -> CredentialKind {
        self.kind
    }

    /// The stored value: P-256 `x‖y` or an address.
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Whether `sig` is a proof of possession of this credential over `reg_msg` ([EL-05], see
    /// [`verify_pop`]).
    pub fn verify_pop(&self, reg_msg: alloy_primitives::B256, sig: &[u8]) -> bool {
        verify_pop(self.kind, &self.value, reg_msg, sig)
    }

    /// The SPK fingerprint an authority's agent shows before DKG round 0, for comparison out of
    /// band ([KG-07]).
    ///
    /// **Proposed** format: the first 16 bytes of `keccak256(abi.encode("rayshomar/spk-fingerprint/v1",
    /// uint8 kind, bytes credential))`, as 32 lowercase hex digits in eight groups of four
    /// separated by spaces, e.g. `1a2b 3c4d 5e6f 7a8b 9c0d 1e2f 3a4b 5c6d`. 128 bits, so finding
    /// another key with the same fingerprint stays out of reach (data formats §3).
    pub fn fingerprint(&self) -> String {
        let hash = keccak256(
            <(sol_data::String, sol_data::Uint<8>, sol_data::Bytes)>::abi_encode_params(&(
                "rayshomar/spk-fingerprint/v1",
                u8::from(self.kind),
                &self.value,
            )),
        );
        let mut out = String::with_capacity(39);
        for (i, pair) in hash[..16].chunks(2).enumerate() {
            if i > 0 {
                out.push(' ');
            }
            let _ = write!(out, "{:02x}{:02x}", pair[0], pair[1]);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A P-256 key on the curve (the generator).
    const G: &str = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

    fn g() -> Vec<u8> {
        alloy_primitives::hex::decode(G).unwrap()
    }

    /// [EL-05] Wrong lengths, P-256 points off the curve or with a coordinate ≥ p, the zero
    /// encoding (no point at infinity) and the zero address are rejected.
    #[test]
    fn malformed_credentials_are_rejected() {
        let mut off_curve = g();
        off_curve[63] ^= 1;
        let mut x_too_big = g();
        x_too_big[..32].fill(0xff);
        for (kind, value) in [
            (CredentialKind::P256, g()[..63].to_vec()),
            (CredentialKind::P256, [g(), vec![0]].concat()),
            (CredentialKind::P256, off_curve),
            (CredentialKind::P256, x_too_big),
            (CredentialKind::P256, vec![0; 64]),
            (CredentialKind::P256, vec![1; 20]),
            (CredentialKind::Secp256k1, vec![0; 20]),
            (CredentialKind::Eoa, vec![0; 20]),
            (CredentialKind::Secp256k1, vec![1; 19]),
            (CredentialKind::Eoa, vec![1; 21]),
            (CredentialKind::Eoa, vec![1; 64]),
        ] {
            assert_eq!(
                Credential::new(kind, &value),
                Err(Error::InvalidCredential),
                "{kind:?} {value:x?}"
            );
        }
        assert!(Credential::new(CredentialKind::P256, &g()).is_ok());
        assert!(Credential::new(CredentialKind::Secp256k1, &[1; 20]).is_ok());
        assert!(Credential::new(CredentialKind::Eoa, &[1; 20]).is_ok());
    }

    /// [KG-07] The fingerprint is stable, eight groups of four hex digits, and differs per kind
    /// and per credential.
    #[test]
    fn fingerprint_is_stable_and_distinct() {
        let p = Credential::new(CredentialKind::P256, &g()).unwrap();
        let a = Credential::new(CredentialKind::Secp256k1, &[1; 20]).unwrap();
        let e = Credential::new(CredentialKind::Eoa, &[1; 20]).unwrap();
        let b = Credential::new(CredentialKind::Secp256k1, &[2; 20]).unwrap();
        let fp = a.fingerprint();
        assert_eq!(fp, a.clone().fingerprint());
        assert_eq!(fp, "9df7 0d51 a777 8b61 0c74 4124 cb8a f71b");
        assert_eq!(fp.len(), 39);
        assert!(fp.split(' ').all(|g| g.len() == 4));
        let mut all = [&p, &a, &e, &b].map(|c| c.fingerprint()).to_vec();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 4);
    }
}
