# Data Formats

> **Status:** 🚧 Partly implemented · **Scope:** serialization, hashing, identifiers and large-data references used across all parts · **Last updated:** 2026-12-31
>
> Decisions: [BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust) (no-chain board), [BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability) (storage strategies, IPFS, ballots on chain, pinning and archive), [BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility) (registration message), [BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest) (release manifest), [ADR-0064](../adr/0064-development-conventions-and-toolchain.md) (identifiers), [ADR-0065](../adr/0065-canonical-encodings.md) (canonical encodings), [ADR-0066](../adr/0066-cryptographic-building-blocks.md) (HPKE, sealed secrets, release manifest), [ADR-0067](../adr/0067-bulletin-board-and-life-cycle.md) (no-chain board), [ADR-0068](../adr/0068-v1-scope-archive-and-retention.md) (archive format, deferrals), [ADR-0069](../adr/0069-typed-abi-encoding-of-tagged-hashes.md) (encoding of the tagged hashes), [ADR-0070](../adr/0070-external-id-format-and-untagged-no-chain-signature-hash.md) (external IDs, the untagged no-chain ballot signature hash), [ADR-0072](../adr/0072-spk-fingerprint-and-webauthn-signature-rules.md) (SPK fingerprint, WebAuthn indices and signature bytes). Terms: [overview §12](../overview.md#12-notation-and-glossary). MUST/SHOULD/MAY per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119). Each requirement starts with an ID `DF-nn` ([BA-01](../adr/Base_Architecture.md#ba-01-decision-records-and-documentation) point 4).

---

## 1. Principles
- **One canonical byte form per object.** Hashes are computed over it, and every part (WASM, Core-API, CLI, contracts) produces and accepts exactly that form.
- **Everything is versioned.** Domain tags carry `/vN`; the BBSC records the protocol version, the TFHE-rs version and parameter set, and the WASM module hashes for its attempt.
- **Untrusted input is size-limited before it is parsed.**

## 2. TFHE objects

> **Status:** 🚧 Partly implemented: [`protocol::fhe`](../../protocol/src/fhe.rs) (rustdoc: `cargo doc -p protocol --features server,test-keys`) writes and reads the EK, EvK, CRS and ballots with safe serialization and the versioned header only, refuses input over each kind's measured size limit before parsing (`ObjectKind::size_limit`), reads the EK, EvK and CRS after checking their hashes and with conformance to `tfhe_params` (`read_ek`, `read_evk`, `read_crs`), and reads ballots in their canonical form only, with conformance parameters from their `BallotShape` and the CRS (`read_ballot`). Only `protocol::fhe` may call `tfhe::safe_serialization` ([clippy.toml](../../clippy.toml)). Raw `bincode` is banned from workspace code by cargo-deny ([deny.toml](../../deny.toml)). No-chain intake and background verification read and verify ballots with `verify_ballot` (feature `server`, [ballot submission §5](ballot-submission.md#5-verification-and-inclusion)). Cipher tally entries are read with their measured limit and conformance to `tfhe_params` and *W* (`read_tally_entry`). The development dealer uses the same bounded serialization for its client key before encryption ([key generation §7](key-generation.md#7-backends)). Development recovery authenticates the encrypted key and checks the decoded key against the compute parameters before decrypting conformant tally entries ([threshold decryption §1.1](threshold-decryption.md#11-development-proof)). The [BBSC](../../contracts/src/interfaces/IFinishing.sol) and no-chain board commit to the cipher tally as described in §2.1. The [CLI](../../cli/src/lib.rs) uses these readers through the encryption crate. EVM integration remains planned.
> The no-chain coordinator checks published EK, EvK and CRS with those readers before unlock. No-chain intake reuses the checked EvK cache and loads the EK and CRS from the same signed publication. It uses the shape-specific byte limit and conformant reader before accepting the proof. [Ballot verification](../../src/dkg/ballots.rs)
> The [Rust `encryption` crate](../../wasm/encryption/src/lib.rs) checks the EK and CRS with the shared readers, using the declared ballot shape for CRS conformance, and writes the proven list with `safe_serialize`.


**[DF-01]** TFHE objects (EK, EvK, CRS, ballot lists, cipher tally, DSK shares) MUST be serialized with TFHE-rs's **safe serialization** (`tfhe::safe_serialization` in Rust, the `safe_serialize` / `safe_deserialize` methods in the JS API):

- it embeds a type and version header, so objects remain readable across TFHE-rs versions;
- deserialization takes a **size limit** and fails safely above it;
- for ciphertext lists, **conformant deserialization** additionally checks the object against expected parameters (parameter set, number and types of entries) before use.

Requirements:
- **[DF-02]** Core-API and the CLI MUST deserialize every TFHE object received from outside with a size limit.
- **[DF-03]** Core-API and the CLI MUST deserialize every ballot with conformance parameters derived from the ballot type ([ballot types](ballot-types.md)).
- **[DF-04]** The raw `bincode` serialization used by the removed legacy prototype ([src/Design.md §12](../../src/Design.md#12-legacy-prototype-in-src)) MUST NOT be used for new data.
- **[DF-23]** Core-API, the CLI and the WASM modules MUST check the bytes of the EK, EvK and CRS against the hashes the BBSC records (`ek_hash`, `evk_hash`, `crs_hash`) before parsing them, and MUST check the parsed objects for conformance to `tfhe_params` (the CRS also to `crs_max_bits`) before using them. TFHE-rs's EvK reader can allocate without bound or panic on hostile bytes despite the size limit, and TFHE-rs encrypts with the parameters stored in the EK ([review M1-4-02, M1-4-03](../reviews/2026-10-22-m1-4-tfhe.md#m1-4-02-a-hostile-evk-defeats-the-size-limit)).
- **[DF-24]** Core-API and the CLI MUST refuse ballot bytes that differ from the safe serialization of the list they decode to (older version tags, trailing bytes), so that one ballot has one `payload_hash` ([review M1-4-04](../reviews/2026-10-22-m1-4-tfhe.md#m1-4-04-ballot-bytes-are-malleable-through-version-tags)).
- **Cipher tally:** each tally entry is a safe-serialized `FheUint<W>`, with the compute parameters from `tfhe_params` and the configured width. The entries are carried in the payload of §2.1.
- The size limits per object kind, with the measured sizes and margins, are in the rustdoc of `protocol::fhe::ObjectKind::size_limit`. They assume at most `MAX_BALLOT_BLOCKS` blocks per ballot, a **Proposed** cap until the ballot-size limits of [BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets) and [BS-21] are finalized (#66).

### 2.1 Finishing payloads

> **Status:** ✅ Shared v1 readers, writers and commitments are implemented in [`protocol::finishing`](../../protocol/src/finishing.rs) and covered by the [payload conformance tests](../../protocol/tests/finishing_payloads.rs). The outer board entries and their hash checks are described in §6. The [no-chain Finishing worker](../../src/workers/finishing.rs) uses the canonical tally, partial and result payloads. The [agent](../../cli/src/agent.rs) and [verifier](../../cli/src/agent/verifier.rs) use these payloads on signed no-chain boards.

Each payload is the Solidity ABI encoding of the listed arguments as top-level fields. The first field is a literal `string` tag.

| Payload | ABI arguments | Commitment |
|---|---|---|
| Cipher tally | `abi.encode("rayshomar/tally/v1", bytes[] entries)` | `tally_hash = cipher_tally_ref.hash = keccak256(payload)` |
| Partial | `abi.encode("rayshomar/partial/v1", bytes share, bytes proof)` | `partial_ref.hash = keccak256(payload)` |
| `single_choice/v1` result | `abi.encode("rayshomar/result/single_choice/v1", uint64[] counts, bool has_blanks, uint64 blanks)` | `result_hash = keccak256(payload)` |

- **[DF-25]** Tally producers and readers MUST use the cipher tally layout and commitment in the table. Entries follow the configured ballot type's order, with the invalid-count entry last when enabled. Readers MUST reject the wrong tag, noncanonical ABI, the wrong number of entries and any entry that fails size-limited, conformant reading at the configured width and compute parameters. Apply the shape-derived envelope bound before decoding and check the BlobRef against the bytes before deserializing an entry ([DF-05]).
- **[DF-26]** Partial producers and readers MUST use the partial layout and commitment in the table. Readers MUST reject the wrong tag, noncanonical ABI and field lengths outside the frozen backend's limits. Apply the backend-derived envelope bound before decoding and verify the BlobRef against the bytes before using the fields ([DF-05]). The board entry identifies the session and party. For `insecure-dev/v1`, the share is the backend's raw 32-byte share and the proof is its credential signature, in the format of [DF-21], bounded by the backend's existing 64 KiB limit.
- **[DF-27]** Result producers and readers MUST use the result layout and commitment in the table for unweighted `single_choice/v1` with `report_invalid = false`. The count array has one element per candidate, in candidate order. The flag equals the frozen `allow_blank`. When the flag is false, the encoded blank count is zero. When it is true, the blank count is the counted-list length minus the sum of the candidate counts. Readers MUST reject the wrong tag, noncanonical ABI and fields inconsistent with this configured shape and decoded result. Apply the shape-derived envelope bound before decoding.

Canonical ABI checks include equality to the bytes of the re-encoded fields. The tally and partial payload bytes are the inner object committed by the BlobRef. The board's signed entry and the commitment to the counted list are separate.

The managed development board applies the partial envelope and 64 KiB submitter signature limits at admission ([DF-26]). Finishing checks historical partial row sizes before loading the signed tail. Oversized records remain available through the historical board log.

## 3. Hashing and domain separation

> **Status:** 🚧 Partly implemented: The shared encodings, including the no-chain ballot signature hash ([DF-20]) and `ElectionConfig` with `config_hash`, live in [`protocol::encoding`](../../protocol/src/encoding.rs) and are tested against Foundry vectors. The development tally and partial digests live in the [native backend](../../wasm/dkg/src/insecure_dev/decryption.rs). The eligibility leaves are in [`protocol::merkle`](../../protocol/src/merkle.rs), tested against OpenZeppelin vectors. Remaining: the replacement hash and the registration statistics (#59), the BBSC side (#26).
> The [Rust `encryption` crate](../../wasm/encryption/src/lib.rs) uses the shared ballot metadata for proof generation and the shared no-chain digest for client signing. It hashes the exact bytes of the serialized ciphertext.

The hash function is **keccak256** everywhere data is referenced on chain, so contracts can verify it cheaply. Every hashed message starts with a domain tag, except the one listed as an exception:

| Tag | Used for | Defined in |
|---|---|---|
| `rayshomar/register/v1` | Registration message signed as proof of possession; bound to the attempt ([BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility)) | [eligibility](eligibility.md#2-registration-state-ready) |
| `rayshomar/replace/v1` | Authorization of a credential replacement, signed by the currently registered credential ([BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility), [ADR-0065](../adr/0065-canonical-encodings.md)) | [eligibility](eligibility.md#2-registration-state-ready) |
| *(OpenZeppelin standard leaf, no tag)* | Eligibility leaves | [eligibility](eligibility.md#3-the-eligibility-tree-state-starting) |
| `rayshomar/ballot/v1` | ZK proof metadata of a ballot | [ballot submission](ballot-submission.md#1-the-ballot-payload) |
| `rayshomar/dkg/v1` | DKG session ID | [key generation](key-generation.md#1-parties-and-parameters) |
| `rayshomar/dkg-message/v1` | Ceremony signature on a DKG message ([KG-08], [KG-09]) | [key generation §4](key-generation.md#4-message-transport) |
| `rayshomar/insecure-dev/share/v1` | Commitment to a development dealer share | [key generation §7](key-generation.md#7-backends) |
| `rayshomar/insecure-dev/transcript/v1` | Development ceremony transcript hash | [key generation §7](key-generation.md#7-backends) |
| `rayshomar/tally/v1` | Cipher tally payload and attestation hash | §2.1 |
| `rayshomar/partial/v1` | Partial payload and BlobRef hash | §2.1 |
| `rayshomar/result/single_choice/v1` | Plaintext result payload and attestation hash | §2.1 |
| `rayshomar/insecure-dev/tally/v1` | Cipher tally digest inside the development partial proof | [threshold decryption §1.1](threshold-decryption.md#11-development-proof) |
| `rayshomar/insecure-dev/partial/v1` | Signature binding a development share to its session, party and tally | [threshold decryption §1.1](threshold-decryption.md#11-development-proof) |
| `rayshomar/board/v1` | No-chain board entries | §6 |
| `rayshomar/config/v1` | `config_hash`, the hash of the BBSC configuration that authorities sign in DKG round 0 ([BA-21](../adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters)); encoding below | [key generation](key-generation.md#4-message-transport) |
| `rayshomar/receipt/v1` | Submission receipt signed by Core-API's operator key ([BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability)) | [ballot submission](ballot-submission.md#2-aided-path-erc-4337) |
| `rayshomar/election/v1` | Election reference stored in the BBSC configuration ([ADR-0069](../adr/0069-typed-abi-encoding-of-tagged-hashes.md)) | [contracts/Design.md §2.1](../../contracts/Design.md#21-state) |
| `rayshomar/spk-fingerprint/v1` | SPK fingerprint an authority's agent shows before DKG round 0 ([KG-07], [ADR-0072](../adr/0072-spk-fingerprint-and-webauthn-signature-rules.md)): the first 16 bytes of `keccak256(abi.encode("rayshomar/spk-fingerprint/v1", uint8 kind, bytes credential))`, in eight groups of four hex digits; not signed or put on chain. Reference: rustdoc of `protocol::credential::Credential::fingerprint` ([`protocol/src/credential.rs`](../../protocol/src/credential.rs)) | [key generation](key-generation.md#4-message-transport) |
| *(none: exception)* | No-chain ballot signature: the hash a voter's SSK signs over a ballot in no-chain mode. It has no tag of its own because the ballot metadata it covers starts with `rayshomar/ballot/v1` ([ADR-0070](../adr/0070-external-id-format-and-untagged-no-chain-signature-hash.md)) | [ballot submission §7](ballot-submission.md#7-no-chain-mode) |

**Exception:** WASM artifacts are identified by their **SHA-256** digest, so the same value works for browser Subresource Integrity (`integrity="sha256-…"`) and for the BBSC record. The maintainers' signed **release manifest** lists the approved digests ([BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest), §8).

Payload hashes are always taken over the exact serialized bytes (`payload_hash = keccak256(bytes)`).

**Encoding of the tagged hashes** ([ADR-0069](../adr/0069-typed-abi-encoding-of-tagged-hashes.md)). Every tagged message is the Solidity ABI encoding of the tag (a `string`) followed by typed fields, so Solidity and alloy's `sol-types` produce the same bytes:

| Hash | Encoding |
|---|---|
| `reg_msg` | `keccak256(abi.encode("rayshomar/register/v1", bytes32 core_instance_id, bytes16 election_id, uint32 attempt_no, string external_id, uint8 kind, bytes credential))` |
| Replacement | `keccak256(abi.encode("rayshomar/replace/v1", bytes32 reg_msg_new))` |
| Ballot metadata | `abi.encode("rayshomar/ballot/v1", uint256 chain_id, address bbsc, bytes32 eligibility_leaf)` (the proof's metadata bytes, not hashed) |
| `session_id` | `keccak256(abi.encode("rayshomar/dkg/v1", uint256 chain_id, address bbsc))` |
| DKG message | `keccak256(abi.encode("rayshomar/dkg-message/v1", bytes32 session_id, uint16 round, uint16 from, uint16 to, bytes payload, bytes32 approval_commitment))` |
| Finishing payload hashes | Keccak of the canonical ABI payload bytes in §2.1 |
| Development tally digest | `keccak256(abi.encode("rayshomar/insecure-dev/tally/v1", string tfhe_params, uint8 tally_width, bytes32 ek_hash, bytes32 evk_hash, bytes32 crs_hash, bytes32[] entry_hashes))`, with `keccak256(entry_bytes)` for each entry in tally order |
| Development partial | `keccak256(abi.encode("rayshomar/insecure-dev/partial/v1", bytes32 session_id, uint16 party, bytes32 tally_digest, bytes32 commitment))`, using the development tally digest above and the commitment from [key generation §7](key-generation.md#7-backends) |
| Board entry | `keccak256(abi.encode("rayshomar/board/v1", uint64 seq, bytes32 prev_hash, uint8 kind, bytes payload, uint64 timestamp))` (§6) |
| `config_hash` | Below ([DF-07]) |
| Receipt | `keccak256(abi.encode("rayshomar/receipt/v1", bytes32 user_op_hash, address bbsc, uint64 received_at))` |
| Election reference | `keccak256(abi.encode("rayshomar/election/v1", bytes32 core_instance_id, bytes16 election_id, uint32 attempt_no))` |
| No-chain ballot signature | `keccak256(abi.encode(bytes metadata, bytes32 payload_hash))`, with `metadata` the ballot metadata bytes; untagged ([DF-20]) |

`kind` is the credential kind code of [eligibility §1](eligibility.md#1-credentials); `credential` is the stored value (P-256 `x‖y`, 64 bytes, or an address, 20 bytes); `election_id` is the UUID's 16 bytes. In no-chain mode `chain_id = 0` and `bbsc` is the board ID (§5).

**DKG messages.** Sender and recipient indices start at 1 in party-list order, with `0xffff` for broadcast. Round 0 broadcasts the 32 serialized bytes of the party's ephemeral X25519 public key as `payload`. Validation rejects keys that yield an all-zero X25519 shared result. Round 0's `approval_commitment` is `keccak256(abi.encode(string backend_id, string tfhe_params, Party[] parties, uint8 t, uint32 crs_max_bits, bytes32 config_hash, VerifierPolicy verifier_policy))`, using the shared configuration types below. The crate checks that the approval encoding fits within 16 MiB before encoding or hashing it and computes the commitment once per inbox. Later rounds use a zero `approval_commitment` and carry backend data as `payload`, encrypted for a named recipient (§7). The digest is signed in the party's credential format ([DF-21]).

The board carries `abi.encode(bytes payload, bytes signature)` as the data named by its BlobRef, with sender derived from the entry's party leaf. The signature inside those bytes authenticates the ceremony message. The no-chain submitter separately signs the board entry payload (§6).

The development tally digest is local to the backend proof. The board's `tally_hash` follows the cipher tally format in §2.1.

- **[DF-17]** Every domain-tagged hash and the ballot metadata MUST be encoded exactly as in the table above, with `abi.encode` and the listed field types; `abi.encodePacked` MUST NOT be used for them ([ADR-0069](../adr/0069-typed-abi-encoding-of-tagged-hashes.md)).
- **[DF-20]** The no-chain ballot signature MUST be over `keccak256(abi.encode(bytes metadata, bytes32 payload_hash))` as in the table above. It is the only hash without a tag of its own ([ADR-0070](../adr/0070-external-id-format-and-untagged-no-chain-signature-hash.md)).

**Configuration hash** ([ADR-0065](../adr/0065-canonical-encodings.md)). The configuration group of the BBSC ([contracts/Design.md §2.1](../../contracts/Design.md#21-state)) is defined once, as the Solidity struct `ElectionConfig` in `contracts/src/interfaces/`, and bound in Rust with alloy's `sol!`. Every field of it, the WASM digests included, is set at deployment.

- **[DF-07]** `config_hash` MUST be `keccak256(abi.encode("rayshomar/config/v1", config, parties, t))`, over the `ElectionConfig`, the ordered party list and the threshold *t*. It MUST NOT cover the eligibility root or the leaf list ([BA-21](../adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters) point 6).

Ballot parameters ([ballot types §1](ballot-types.md#1-the-ballot-type-framework)) and registration statistics ([eligibility §3](eligibility.md#3-the-eligibility-tree-state-starting)) are ABI-encoded structs as well, hashed as payloads.

### 3.1 Signature encodings

> **Status:** ✅ Implemented. Encodings and verdicts follow the vendored OpenZeppelin Contracts v5.7.0, so the SAC calls its libraries directly ([ADR-0066](../adr/0066-cryptographic-building-blocks.md) point 1, [BA-12](../adr/Base_Architecture.md#ba-12-signature-schemes)). Pinned by the Foundry vectors in `test-vectors/signatures.json`, checked with those libraries. The Rust side is [`protocol::signature`](../../protocol/src/signature.rs) (rustdoc: `cargo doc -p protocol`), reproducing every verdict. The [SAC tests](../../contracts/test/SharedAccount.t.sol) check the same secp256k1, raw P-256 and WebAuthn vectors, including both assertion indices on both deployments.

A credential signs a 32-byte hash: `reg_msg` for a PoP, the replacement hash of [EL-13], `userOpHash` for a UserOp, or the no-chain ballot signature hash ([DF-20]). The credential kinds are those of [eligibility §1](eligibility.md#1-credentials).

| Kind | `sig` | Accepted when (OpenZeppelin) |
|---|---|---|
| `1` raw | `r‖s`, exactly 64 bytes, an ECDSA-P256 signature with the hash itself as the digest (no further hashing) | `P256.verify(hash, r, s, x, y)`: 0 < r < n, 0 < s ≤ n/2 (high *s* rejected), the key on the curve |
| `1` WebAuthn | Any other length: `abi.encode(r, s, challengeIndex, typeIndex, authenticatorData, clientDataJSON)`, the fields of `WebAuthn.WebAuthnAuth` encoded as a tuple, as `WebAuthn.tryDecodeAuth` reads them (that is `abi.encode(auth)` without its leading offset word) | `tryDecodeAuth` succeeds and `WebAuthn.verify(abi.encodePacked(hash), auth, x, y)` with UV required: [EL-15], plus authenticator data of at least 37 bytes, the BS flag only with BE, `"type":"webauthn.get"` at `typeIndex` and `"challenge":"<base64url(hash), unpadded>"` at `challengeIndex` of the client data, both indices below its length (checked by the SAC itself, as OpenZeppelin's type check wraps around 2²⁵⁶; [ADR-0072](../adr/0072-spk-fingerprint-and-webauthn-signature-rules.md)), and the `P256.verify` rules over `sha256(authenticatorData ‖ sha256(clientDataJSON))` |
| `2` | `r‖s‖v`, exactly 65 bytes, `v` ∈ {27, 28}, over the hash itself | `ECDSA.tryRecover(hash, sig)` returns the credential address without error (s ≤ n/2, `ecrecover` succeeds) |
| `3` (PoP and replacement only) | `r‖s‖v` as kind 2, over the EIP-191 hash `keccak256("\x19Ethereum Signed Message:\n32" ‖ hash)` (`personal_sign` of the 32 bytes) | `ECDSA.tryRecover(MessageHashUtils.toEthSignedMessageHash(hash), sig)` returns the credential address without error |

A kind-1 `sig` of 64 bytes is raw and any other is a WebAuthn assertion; an encoded assertion is always longer (eight 32-byte words before its data). A credential of another length than eligibility §1 gives is rejected.

- **[DF-21]** Signatures by credentials MUST be encoded, and MUST be accepted exactly when, as in the table above, in Core-API, `rayshomar-cli` and the SAC.

The encoding of a WebAuthn assertion is not unique: anyone can append bytes to a valid one, or move its client data and repoint the offset, without the key, and it stays valid. Raw P-256 and secp256k1 signatures cannot be changed without the key, as high *s* is rejected.

- **[DF-22]** Core-API, `rayshomar-cli` and the contracts MUST NOT identify, deduplicate or detect replays of a signed message by the `sig` bytes of a credential's signature; they use the signed hash (`userOpHash`, `reg_msg`, …), the receipt or the board entry instead ([ADR-0072](../adr/0072-spk-fingerprint-and-webauthn-signature-rules.md)).

## 4. Large data and blob references

> **Status:** 🚧 Partly implemented: `BlobRef` and its [DF-05] check (`BlobRef::matches`) are in [`protocol::encoding`](../../protocol/src/encoding.rs). Core-API streams no-chain DKG artifacts from the configured Kubo endpoint and checks committed size, digest and availability before use ([DF-05], [DF-06]). No-chain verification checks the EK and CRS bytes against their signed references whether read from the inline mirror or the artifact store. [Key loading](../../src/dkg/outputs.rs) The verifier also checks inline ballot size and hash against the signed ballot reference before TFHE parsing. [Verifier worker](../../src/workers/verifier.rs) General pinning and the archive ([DF-16]) remain pending.

Large objects are stored according to the attempt's strategy ([BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability)). The BBSC refers to each of them with a **BlobRef**:

| Field | Type | Meaning |
|---|---|---|
| `strategy` | `uint8` | `1` calldata/event, `2` contract storage, `3` off-chain DA |
| `hash` | `bytes32` | keccak256 of the serialized bytes (always present) |
| `size` | `uint64` | Byte length |
| `uri` | `string` | For off-chain: `ipfs://<CID>` ([BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability)); empty otherwise |

For `calldata`, the bytes are located through the event that carries them (transaction hash and log index, kept by Core's indexer). For `storage`, they are read from the BBSC directly.

| Object | Relative size | Allowed strategies |
|---|---|---|
| Ballot (`ProvenCompactCiphertextList`) | Kilobytes; grows with entries | `calldata` or `storage` only; with an `offchain` election, ballots use `calldata` ([BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability)) |
| EK | Medium (parameter-dependent) | any |
| CRS | Medium to large (grows with `crs_max_bits`) | any; off-chain recommended on L1 |
| **EvK** | **Very large** (tens to hundreds of MB, parameter- and compression-dependent) | **off-chain only** |
| DKG messages | Backend-dependent | any |
| Eligibility leaf list | ~100 bytes × participants | any |
| Registration statistics ([BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility); ABI-encoded struct, [EL-14]) | Small | any |
| Cipher tally | Small to medium | any |
| Partial decryptions + proofs | Small to medium (backend-dependent) | any |
| Result | Small | storage |

**Eligibility leaf list (Proposed, #37).** The bytes are `abi.encode(LeafEntry[])` with `LeafEntry = (uint8 role, uint8 kind, bytes credential, uint64 weight)`, the fields of each leaf ([eligibility §3](eligibility.md#3-the-eligibility-tree-state-starting)), in `leaf_index` order, that is sorted by leaf ascending ([`protocol::merkle::encode_leaf_list`](../../protocol/src/merkle.rs); `decode_leaf_list` refuses any other bytes). Its BlobRef has the election's storage strategy, the keccak256 and size of the bytes and an empty `uri`. In no-chain mode Core-API stores the bytes when it freezes the participants and serves them at `GET /v1/attempts/{attempt_id}/leaf-list`; on an EVM board they travel in `initialize`'s calldata (#52).

**No-chain ballot inputs.** After unlock, the [ballot inputs endpoint](../../src/http/ballots.rs) serves the public parameters, EK and CRS as a single binary [`BallotInputs`](../../protocol/src/board.rs) ABI value. The CLI checks the individual bytes against the signed configuration and key publication before encryption.

**[DF-05]** Every consumer MUST check `keccak256(bytes) == hash` before using fetched bytes.

**[DF-06]** Before a step uses an off-chain object, its availability MUST be checked ([BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability)): a DKG message that cannot be fetched counts as missing for its round, keys that cannot be fetched block `unlock()`, and verifiers do not attest a tally or result whose inputs they cannot fetch.

Off-chain objects stay available beyond Core-API's own pinning ([BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability)):
- verifiers pin every object they fetch for attestation;
- when an attempt reaches a terminal state after deployment, Core-API exports and pins an **archive** of every off-chain object its BBSC references. Each object in it is checked against its BlobRef hash, so the archive needs no on-chain reference.

**[DF-16]** The attempt archive MUST be a CAR file (IPFS's content-addressed archive format) holding every off-chain object the BBSC references, each matching its BlobRef hash ([ADR-0068](../adr/0068-v1-scope-archive-and-retention.md)).

## 5. API and identifier conventions

> **Status:** 🚧 Partly implemented. The identifier types, the external ID check ([DF-18]) and the strict text forms ([DF-19]) are in [`protocol::ids`](../../protocol/src/ids.rs). The organization, election and participant endpoints check external IDs, verifier addresses and UUIDs before storage ([Core-API §4](../../src/Design.md#4-api-surface-groups-only)). The no-chain signing helper and intake endpoint share the canonical JSON request in [`protocol::board::BallotSubmission`](../../protocol/src/board.rs).

- **JSON over HTTP** (Core-API). Large binary objects are transferred as `application/octet-stream` or referenced by URI, never embedded in JSON.
  - **[DF-19]** Hashes, public keys, signatures and other byte strings MUST be written as `0x` and lowercase hex. Addresses MUST be all lowercase, or mixed case with a valid EIP-55 checksum. UUIDs MUST be hyphenated lowercase. Core-API MUST reject every other form (uppercase hex, hex without `0x`, a wrong checksum, simple, `urn:uuid:` or braced UUIDs) before it compares or stores the value ([review M1-1-03](../reviews/2026-10-20-m1-1-encodings.md#m1-1-03-non-canonical-hex-and-uuid-text-is-accepted)).
- **Time:** Unix seconds, UTC. On chain, `block.timestamp` is authoritative.
- **Identifiers:**

| Identifier | Format |
|---|---|
| `election_id`, `attempt_id`, other Core-internal IDs | UUID v7, time-ordered ([ADR-0064](../adr/0064-development-conventions-and-toolchain.md)) |
| External IDs from the Interface (election, voter, authority, organization) | Opaque strings of 1–128 printable ASCII characters, never PII ([P1](../overview.md#10-design-principles), [DF-18]) |
| `chain_id` | EIP-155 chain ID; `0` in no-chain mode |
| `core_instance_id` | `bytes32`, configured per Core deployment, so registration messages from different Core deployments can't collide |
| No-chain board ID | The attempt's UUID v7 left-padded to an `address` (`address(uint160(uint128(attempt_id)))`): it takes the place of the BBSC address in no-chain mode ([ADR-0069](../adr/0069-typed-abi-encoding-of-tagged-hashes.md)) |

- **[DF-18]** An external ID MUST be 1 to 128 bytes, each in 0x21–0x7E (printable ASCII: no space, control or non-ASCII character), so characters, bytes and UTF-16 units count the same and `reg_msg` hashes one byte form. Core-API MUST reject any other external ID ([ADR-0070](../adr/0070-external-id-format-and-untagged-no-chain-signature-hash.md)).

## 6. No-chain board entries

> **Status:** 🚧 Partly implemented: the entry hash and the kind codes are in [`protocol::encoding`](../../protocol/src/encoding.rs). The `board_entry` table exists, append-only by trigger ([db/Design.md §4.16](../../db/Design.md#416-board_entry-core-owned-no-chain-mode-only), [ADR-0067](../adr/0067-bulletin-board-and-life-cycle.md) point 4). Core-API's `DbBoard` ([Core-API §7](../../src/Design.md#7-bulletin-board-abstraction)) appends the signed, hash-chained log with receipts, stores authority signatures for DKG messages and partials, verifier signatures for tally and result attestations ([DF-13]), and voter ballot signatures ([DF-20], [DF-21]). Core-API serves the log with every signature and `test_election: true` at `GET /v1/attempts/{attempt_id}/board` ([DF-14], [DF-15]). [`protocol::board`](../../protocol/src/board.rs) checks the chain, entry formats and signatures through all nine kinds. The [ballot intake response](../../src/http/ballots.rs) carries the sequence, entry hash, head hash and operator signature from the same committed append. The no-chain verifier reads kind-2 entries by attempt and index and appends kind-3 verdict batches under `single`.

In no-chain mode, which is for development and tests only ([BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)), the bulletin board is an append-only, hash-chained log in the Core DB ([BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)):

| Field | Meaning |
|---|---|
| `seq` | `uint64`: 0, 1, 2, … per attempt |
| `prev_hash` | `bytes32`: `entry_hash` of entry `seq − 1` (zero for the first) |
| `kind` | `uint8`: the BBSC event it replaces: `1` configuration, `2` ballot, `3` ballot verification, `4` DKG message, `5` cipher tally, `6` tally attestation, `7` partial decryption, `8` result, `9` transition ([ADR-0069](../adr/0069-typed-abi-encoding-of-tagged-hashes.md)) |
| `payload` | `bytes`: ABI-encoded fields of that event, with BlobRefs for large data |
| `timestamp` | `uint64`: Core's clock |
| `entry_hash` | `keccak256(abi.encode("rayshomar/board/v1", seq, prev_hash, kind, payload, timestamp))` ([DF-17]) |
| `signature` | Core's operator key over `entry_hash` (secp256k1, EIP-191) |
| Submitter signature | DKG messages and partials carry the named authority's SSK signature over `keccak256(payload)`. Attestations carry the verifier's account-key signature. Ballots carry the voter's signature as specified in the proposed payload below. Core's own entries leave it empty. |

The ABI layouts of the **Proposed** payloads are in [`protocol::board`](../../protocol/src/board.rs).

- Kind 2 (`Ballot`) carries the leaf, consecutive index, payload hash, role, credential kind, weight, board ID, credential, Merkle proof, BlobRef and inline bytes. Its submitter signature is the voter's signature over [DF-20], in the format of [DF-21]. The verifier checks the proof against the configuration's eligibility root. Clients with an independently known board ID use `verify_log_for_board` to bind the ballot signature checks to that board.
- Kind 3 (`BallotVerification`) carries one batch of parallel index, status and witness lists. The witness slot carries the reason code for a rejection, the newer verified index for a skip, or zero for verification. `DbBoard` accepts verified and rejected under `single`. Core signs the entry with its operator key.
- Kind 5 (`CipherTally`) carries the counted indices in ascending ballot-index order. The counted-list hash and BlobRef commit to `abi.encode(uint64[])` of those indices ([DF-05]). `DbBoard` checks the claimed count and compares the indices with its verified ballot set under `single` ([TD-05]). The cipher-tally BlobRef's hash is `tally_hash` ([DF-25]). The event exposes the matching cipher-tally bytes for calldata and storage, or the IPFS reference for off-chain storage. The counted list remains inline. Ballots and the counted list use storage on storage elections and calldata otherwise, while the cipher tally and partials use the frozen election strategy (BA-11). Earlier development entries with references alone remain readable for inspection. They lack the evidence required by current log verification and leave the decryption window closed.
- Kind 6 (`Attestation`) carries the session ID, subject (1 tally, 2 result), verifier address and attested hash. The verifier signs `keccak256(payload)` in the kind-2 encoding of [DF-21]. Log verification checks the signature against the verifier set in the configuration entry.
- Kind 7 (`PartialDecryption`) carries the session ID, party leaf, BlobRef, and inline bytes for the inline storage strategies. Its BlobRef commits to the inner partial payload ([DF-26]). Core uses leaf zero and only the operator signature. Authorities provide their party-list leaf's signature over `keccak256(payload)` ([DF-13], [DF-21]). Admission and log verification check inline bytes against the BlobRef ([DF-05]) and require off-chain references to contain a complete CID that is valid as the bare `ipfs://` authority. The verifier also applies the empty-URI rule to inline ballots. Clients with an independently known board ID can use `verify_log_for_board` to bind DKG messages, partials and attestations to its session.
- Kind 8 (`ElectionResult`) carries the result bytes and their keccak256 hash ([DF-27]). The entry carries the operator signature, and log verification checks the hash against the bytes.
- Kind 9 action 1 (`PublishKeys`) carries `abi.encode(PublishedKeys)` with the EK, EvK, CRS, ordered VK references and transcript hash. EK, CRS and VK references follow the frozen strategy. EvK is an IPFS reference under every strategy. Core checks that the signed references resolve to the finalized artifacts before unlock ([KG-13], [DF-05], [DF-06], [DF-23]). Cold EvK loads verify the signed prefix in pages through the Unlock entry. The development dealer broadcast can restore the inline EK, CRS and VK mirrors against the signed references after the snapshot is gone.
- Kind 9 action 8 (`PartialVerification`) carries `abi.encode(PartialVerification)` in its transition data. It records Core's finding on the named party's partial and carries only the operator signature.
- Kind 9 actions 9 and 10 (`OpenDkgRound` and `CloseDkgRound`) carry `abi.encode(DkgRound)` with the session ID and zero-based round. Only the operator signs these transitions. The opening entry’s timestamp plus `dkgRoundSecs` in the signed configuration sets the admission deadline, inclusive ([KG-12]). The kind-4 message carries the ceremony payload and signature using the configured inline or off-chain storage strategy. The managed board checks the development dealer's sender and recipient routes and bounds the inline data, declared artifact size and outer signature before encoding the entry. Core verifies the committed size and hash after fetching ([KG-10], [DF-05], [DF-06]).
- An authenticated no-chain equivocation can appear as two different, signed payloads in the same slot. The action-6 abort’s existing blame reference commits to the evidence stored in the session mirror, which identifies both entries by hash.

- Core returns `(seq, entry_hash, head_hash)` as a signed receipt for every submission.
- Anyone given the log can verify the chain of hashes and signatures.

Requirements ([ADR-0067](../adr/0067-bulletin-board-and-life-cycle.md)):
- **[DF-13]** Core-API MUST append an authority's DKG message or partial only with a valid signature by the SSK of a party-list leaf named in its payload, and a verifier's attestation only with a valid signature by an approved verifier's account key. It MUST store that signature in the entry. ✅ Implemented on `DbBoard` for DKG messages, partials, tally attestations and result attestations.
- **[DF-14]** Core-API MUST serve an attempt's board log, entries and signatures, so clients can verify it themselves.
- **[DF-15]** Core-API MUST mark a no-chain election as a test election in its API and in the board's configuration entry.
- The `board_entry` table is append-only, enforced by a trigger and by DB grants ([db/Design.md §4.16](../../db/Design.md#416-board_entry-core-owned-no-chain-mode-only)).
- Deferred after v1 ([ADR-0068](../adr/0068-v1-scope-archive-and-retention.md)): periodically anchoring the head hash on a public chain, so later rewriting would be detectable.

## 7. Encryption to a party and sealed secrets

Decided in [ADR-0066](../adr/0066-cryptographic-building-blocks.md).

**Encryption to a party.** DKG point-to-point payloads ([key generation §4](key-generation.md#4-message-transport)), the shares the `insecure-dev` dealer sends ([key generation §7](key-generation.md#7-backends)) and registration tokens in `token_only` elections ([eligibility §2](eligibility.md#2-registration-state-ready)) are encrypted to the recipient's X25519 public key.

- **[DF-08]** Encryption to a party's public key MUST use HPKE (RFC 9180) in base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305. Each use binds its context in the HPKE `info`; for DKG payloads, see [KG-19].

🚧 [The DKG transport](../../wasm/dkg/src/hpke.rs) uses `abi.encode("rayshomar/dkg-hpke/v1", bytes32 session_id, uint16 round, uint16 recipient)` as `info` and empty associated data. One encapsulation encrypts one payload. Its wire bytes are the 32-byte encapsulated key followed by the ciphertext with its 16-byte authentication tag. The development dealer uses the same transport for shares. Organizer token delivery is separate.

X25519 is not post-quantum ([security model §5.1](../security-model.md#51-post-quantum-status-of-published-data), T33).

**Sealed secrets.** One versioned envelope holds every secret that a participant's device keeps at rest: the browser's `SealedSecret` ([wasm/Design.md §3](../../wasm/Design.md#3-shared-types-and-conventions)), the CLI keystore and DSK share backups ([key generation §6](key-generation.md#6-storing-dsk-shares)). Core-API's own share is envelope-encrypted under a KEK instead ([BA-07](../adr/Base_Architecture.md#ba-07-core-api-key-share)); the KEK wrap format and `kek_id` are in [Core-API §8](../../src/Design.md#8-keys-and-secrets).

- **[DF-09]** The envelope MUST carry a header with its version, its kind and the Argon2id parameters, and MUST encrypt with XChaCha20-Poly1305 under a key derived from the passphrase with Argon2id.

🚧 [The shared codec](../../protocol/src/sealed_secret.rs) implements the version 1 passphrase envelope. The 15-byte header contains a big-endian `uint16` version (1), a `uint8` kind (1 for a signing key, 2 for a decryption share), and three big-endian `uint32` Argon2id costs (memory in KiB, iterations, lanes). The header is the AEAD associated data. The remaining bytes are a random 16-byte salt, a random 24-byte nonce and the ciphertext ending in a 16-byte tag. The codec rejects ciphertext bodies over 1 MiB before copying them or deriving a key. Argon2id v1.3 derives a 32-byte key. The codec accepts 19–256 MiB of memory, 2–10 iterations and 1–4 lanes. The default costs are 19 MiB, 2 iterations and 1 lane. The development DSK plaintext holds the 32-byte session ID, the big-endian `uint16` party index and the 32-byte share; its reader checks the corresponding ciphertext length before deriving a key. The [CLI keystore](../../wasm/signing/src/lib.rs) stores one envelope per key. Its signing plaintext contains the one-byte credential kind, one-byte role and 32-byte big-endian scalar. The reader derives the credential after authentication. Backup integration is tracked in #63.

Unlocking is by passphrase; the operating system's keychain comes later. **Proposed:** a WebAuthn PRF output as a further unlock method in browsers.

## 8. Release manifest

> **Status:** 🚧 [Core](../../src/wasm.rs) checks canonical manifests, signatures and artifact bytes. The [demo signer](../../wasm/demo/sign.mjs) is for development. Reproducible releases and independent CLI release verification remain planned.

The maintainers publish a signed manifest for every release ([BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest), [ADR-0066](../adr/0066-cryptographic-building-blocks.md)). Core-API pins only digests from it ([SM-11]), and key-holder agents and `rayshomar-cli verify` check digests and backend IDs against it ([KG-16], [KG-18], [SM-12]).

- **[DF-10]** A release manifest MUST be canonical JSON (RFC 8785) listing every artifact (WASM modules, JS glue, the CLI and key-holder agent binaries) with its name, SHA-256 digest and size, the approved DKG backend IDs, and the protocol and TFHE-rs versions.
- **[DF-11]** A consumer MUST accept a manifest only with valid detached Ed25519 signatures by at least *k* of the *m* keys in its trust list. Core-API's trust list is configured; the CLI's is built in.
- **[DF-12]** The development key, which signs development manifests, MUST NOT be in any release trust list.

`insecure-dev` is never an approved backend in a release manifest ([BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest)). ❓ Who signs, and whether one signer must be independent of the Core operator ([BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest)).

## 9. Open questions
Deferred to implementation:
- ❓ Size limits per object type (§2).
- ❓ Compressed EvK format (depends on the production key backend).
- ❓ Which IPFS pinning services Core and clients use.
- ❓ Format and signing scheme of the release manifest ([BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest)).
