//! Signatures by credentials and proofs of possession (`docs/protocols/data-formats.md` §3.1,
//! `docs/protocols/eligibility.md` §1–2).
//!
//! Every verdict equals that of the vendored OpenZeppelin libraries the SAC calls (`P256`,
//! `WebAuthn`, `ECDSA.tryRecover`, `MessageHashUtils`), in the encodings of [DF-21]. The
//! conformance tests in `protocol/tests/signature_vectors.rs` pin them to the Foundry vectors in
//! `test-vectors/signatures.json`, which `contracts/test/SignatureVectors.t.sol` checks with
//! those libraries.
//!
//! Stubs until #22 implements them.

use alloy_primitives::{Address, B256};

use crate::encoding::CredentialKind;

/// Whether `sig` is a valid kind-1 signature over `hash` by the P-256 key `public_key` (`x‖y`,
/// 64 bytes) ([DF-21]).
///
/// A 64-byte `sig` is raw `r‖s` over `hash` itself, accepted as `P256.verify` does (0 < r < n,
/// 0 < s ≤ n/2, the key on the curve). Any other `sig` is a WebAuthn assertion, decoded as
/// `WebAuthn.tryDecodeAuth` does and accepted as `WebAuthn.verify` with UV required does, with
/// `hash` as the challenge ([EL-15]).
pub fn verify_p256(hash: B256, public_key: &[u8], sig: &[u8]) -> bool {
    let _ = (hash, public_key, sig);
    todo!("#22")
}

/// The signer of the secp256k1 signature `sig` (`r‖s‖v`, 65 bytes) over `hash`, as
/// `ECDSA.tryRecover` returns it: `None` for another length, s > n/2, or a signature that
/// `ecrecover` rejects (v outside {27, 28}, r or s out of range) ([DF-21]).
pub fn recover(hash: B256, sig: &[u8]) -> Option<Address> {
    let _ = (hash, sig);
    todo!("#22")
}

/// The EIP-191 `personal_sign` hash of a 32-byte message,
/// `keccak256("\x19Ethereum Signed Message:\n32" ‖ hash)` (`MessageHashUtils.toEthSignedMessageHash`,
/// [DF-21]).
pub fn eth_signed_message_hash(hash: B256) -> B256 {
    let _ = hash;
    todo!("#22")
}

/// Whether `sig` is a proof of possession of `credential` over `reg_msg` (eligibility §2,
/// [EL-05]): kind 1 per [`verify_p256`]; kind 2 [`recover`]s the credential address from
/// `reg_msg` itself; kind 3 from its [`eth_signed_message_hash`]. A credential of another length
/// than eligibility §1 gives (64 bytes for kind 1, 20 for kinds 2 and 3) is rejected.
///
/// `reg_msg` is the one of the current attempt, so a PoP made for another attempt fails
/// ([EL-04]).
pub fn verify_pop(kind: CredentialKind, credential: &[u8], reg_msg: B256, sig: &[u8]) -> bool {
    let _ = (kind, credential, reg_msg, sig);
    todo!("#22")
}
