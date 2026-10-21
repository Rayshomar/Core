//! Signatures by credentials and proofs of possession (`docs/protocols/data-formats.md` §3.1,
//! `docs/protocols/eligibility.md` §1–2).
//!
//! Every verdict equals that of the vendored OpenZeppelin libraries the SAC calls (`P256`,
//! `WebAuthn`, `ECDSA.tryRecover`, `MessageHashUtils`), in the encodings of [DF-21]. The
//! conformance tests in `protocol/tests/signature_vectors.rs` pin them to the Foundry vectors in
//! `test-vectors/signatures.json`, which `contracts/test/SignatureVectors.t.sol` checks with
//! those libraries.

use alloy_primitives::{Address, B256, U256, eip191_hash_message};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use k256::ecdsa::{RecoveryId, Signature as K256Signature, VerifyingKey as K256Key};
use p256::ecdsa::{Signature as P256Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
use sha2::{Digest, Sha256};

use crate::encoding::CredentialKind;

/// Whether `sig` is a valid kind-1 signature over `hash` by the P-256 key `public_key` (`x‖y`,
/// 64 bytes) ([DF-21]).
///
/// A 64-byte `sig` is raw `r‖s` over `hash` itself, accepted as `P256.verify` does (0 < r < n,
/// 0 < s ≤ n/2, the key on the curve). Any other `sig` is a WebAuthn assertion, decoded as
/// `WebAuthn.tryDecodeAuth` does and accepted as `WebAuthn.verify` with UV required does, with
/// `hash` as the challenge ([EL-15]) and both indices below the client data length.
///
/// The bytes of an assertion are not unique: trailing bytes or a moved field leave it valid, so
/// nothing may be keyed on `sig` ([DF-22]).
pub fn verify_p256(hash: B256, public_key: &[u8], sig: &[u8]) -> bool {
    let Some(key) = p256_key(public_key) else {
        return false;
    };
    match <&[u8; 64]>::try_from(sig) {
        Ok(rs) => verify_prehash(&key, hash.as_slice(), rs),
        Err(_) => WebAuthnAuth::decode(sig).is_some_and(|auth| auth.verify(hash, &key)),
    }
}

/// The P-256 key `x‖y`, if it is 64 bytes, both coordinates are below *p* and the point is on
/// the curve (`P256.isValidPublicKey`); the point at infinity has no such encoding.
pub(crate) fn p256_key(public_key: &[u8]) -> Option<VerifyingKey> {
    let xy: &[u8; 64] = public_key.try_into().ok()?;
    let mut sec1 = [0x04; 65];
    sec1[1..].copy_from_slice(xy);
    VerifyingKey::from_sec1_bytes(&sec1).ok()
}

/// `P256.verify(h, r, s, x, y)`: `from_slice` rejects r or s zero or ≥ n, and the explicit check
/// rejects s > n/2, which the `p256` crate would accept.
fn verify_prehash(key: &VerifyingKey, h: &[u8], rs: &[u8; 64]) -> bool {
    P256Signature::from_slice(rs)
        .is_ok_and(|sig| sig.normalize_s().is_none() && key.verify_prehash(h, &sig).is_ok())
}

/// `WebAuthn.WebAuthnAuth`, borrowed from the encoded assertion.
struct WebAuthnAuth<'a> {
    rs: &'a [u8; 64],
    challenge_index: U256,
    type_index: U256,
    authenticator_data: &'a [u8],
    client_data_json: &'a [u8],
}

impl<'a> WebAuthnAuth<'a> {
    /// `WebAuthn.tryDecodeAuth`: six head words, and each dynamic field's offset and length within
    /// `input`.
    fn decode(input: &'a [u8]) -> Option<Self> {
        if input.len() < 0xc0 {
            return None;
        }
        let word = |at: usize| U256::from_be_slice(&input[at..at + 32]);
        let field = |head: usize| {
            let offset = usize::try_from(word(head))
                .ok()
                .filter(|&o| o <= input.len() - 32)?;
            let len = usize::try_from(word(offset))
                .ok()
                .filter(|&l| l <= input.len() - offset - 32)?;
            Some(&input[offset + 32..offset + 32 + len])
        };
        Some(Self {
            rs: input[..64].try_into().ok()?,
            challenge_index: word(0x40),
            type_index: word(0x60),
            authenticator_data: field(0x80)?,
            client_data_json: field(0xa0)?,
        })
    }

    /// `WebAuthn.verify(abi.encodePacked(hash), auth, x, y)` with UV required ([EL-15]).
    fn verify(&self, hash: B256, key: &VerifyingKey) -> bool {
        const UP: u8 = 0x01;
        const UV: u8 = 0x04;
        const BE: u8 = 0x08;
        const BS: u8 = 0x10;
        let challenge = format!(r#""challenge":"{}""#, URL_SAFE_NO_PAD.encode(hash));
        let flags = self.authenticator_data.get(32).copied().unwrap_or(0);
        self.authenticator_data.len() > 36
            && self.client_data_has(self.type_index, br#""type":"webauthn.get""#)
            && self.client_data_has(self.challenge_index, challenge.as_bytes())
            && flags & UP != 0
            && flags & UV != 0
            && (flags & BE != 0 || flags & BS == 0)
            && verify_prehash(
                key,
                &Sha256::new()
                    .chain_update(self.authenticator_data)
                    .chain_update(Sha256::digest(self.client_data_json))
                    .finalize(),
                self.rs,
            )
    }

    /// Whether the client data holds `expected` at `index`, read at that index as `WebAuthn.sol`
    /// does rather than parsed as JSON. An index at or past the end never matches, so the type
    /// index that wraps around 2²⁵⁶ in `WebAuthn.sol` is rejected, as the SAC's own check does
    /// ([DF-21], ADR-0072).
    fn client_data_has(&self, index: U256, expected: &[u8]) -> bool {
        usize::try_from(index)
            .ok()
            .and_then(|i| self.client_data_json.get(i..i.checked_add(expected.len())?))
            == Some(expected)
    }
}

/// The signer of the secp256k1 signature `sig` (`r‖s‖v`, 65 bytes) over `hash`, as
/// `ECDSA.tryRecover` returns it: `None` for another length, s > n/2, or a signature that
/// `ecrecover` rejects (v outside {27, 28}, r or s out of range) ([DF-21]).
pub fn recover(hash: B256, sig: &[u8]) -> Option<Address> {
    let sig: &[u8; 65] = sig.try_into().ok()?;
    let y_odd = match sig[64] {
        27 => false,
        28 => true,
        _ => return None,
    };
    // `from_slice` rejects r or s zero or ≥ n, as `ecrecover` does; s > n/2 is `tryRecover`'s.
    let rs = K256Signature::from_slice(&sig[..64]).ok()?;
    if rs.normalize_s().is_some() {
        return None;
    }
    let key =
        K256Key::recover_from_prehash(hash.as_slice(), &rs, RecoveryId::new(y_odd, false)).ok()?;
    Some(Address::from_raw_public_key(
        &key.to_encoded_point(false).as_bytes()[1..],
    ))
    .filter(|a| !a.is_zero())
}

/// The EIP-191 `personal_sign` hash of a 32-byte message,
/// `keccak256("\x19Ethereum Signed Message:\n32" ‖ hash)` (`MessageHashUtils.toEthSignedMessageHash`,
/// [DF-21]).
pub fn eth_signed_message_hash(hash: B256) -> B256 {
    eip191_hash_message(hash)
}

/// Whether `sig` is a proof of possession of `credential` over `reg_msg` (eligibility §2,
/// [EL-05]): kind 1 per [`verify_p256`]; kind 2 [`recover`]s the credential address from
/// `reg_msg` itself; kind 3 from its [`eth_signed_message_hash`]. A credential of another length
/// than eligibility §1 gives (64 bytes for kind 1, 20 for kinds 2 and 3) is rejected.
///
/// `reg_msg` is the one of the current attempt, so a PoP made for another attempt fails
/// ([EL-04]).
pub fn verify_pop(kind: CredentialKind, credential: &[u8], reg_msg: B256, sig: &[u8]) -> bool {
    let address = |hash| {
        <[u8; 20]>::try_from(credential).is_ok_and(|a| recover(hash, sig) == Some(Address::from(a)))
    };
    match kind {
        CredentialKind::P256 => verify_p256(reg_msg, credential, sig),
        CredentialKind::Secp256k1 => address(reg_msg),
        CredentialKind::Eoa => address(eth_signed_message_hash(reg_msg)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [EL-15] Client data is matched at the given index only, never past its end, and an index
    /// beyond `usize` is rejected.
    #[test]
    fn client_data_is_matched_at_the_index() {
        let auth = WebAuthnAuth {
            rs: &[0; 64],
            challenge_index: U256::ZERO,
            type_index: U256::ZERO,
            authenticator_data: &[],
            client_data_json: b"xab",
        };
        assert!(auth.client_data_has(U256::from(1), b"ab"));
        assert!(!auth.client_data_has(U256::ZERO, b"ab"));
        assert!(!auth.client_data_has(U256::from(2), b"ab"));
        assert!(!auth.client_data_has(U256::MAX, b"ab"));
    }
}
