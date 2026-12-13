# WASM Modules — Design

> **Status:** 🚧 Partly implemented · **Scope:** client-side cryptography modules and the `rayshomar-cli` that reuses them · **Last updated:** 2026-12-12
>
> Read [docs/overview.md](../docs/overview.md) first. Protocols used here: [ballot types](../docs/protocols/ballot-types.md), [eligibility](../docs/protocols/eligibility.md), [ballot submission](../docs/protocols/ballot-submission.md), [key generation](../docs/protocols/key-generation.md), [threshold decryption](../docs/protocols/threshold-decryption.md), [data formats](../docs/protocols/data-formats.md).

The WASM modules are the parts of Rayshomar-Core that run **on participants' devices**. They handle every client-side secret: signing keys, DSK shares and plaintext choices. This document explains what each module does, its functions with inputs and outputs, how the modules are built and served, and how to use them locally without the Interface.

> **Corrections to the previous plan** (which this document replaces):
> - TFHE-rs's `zk-pok` feature **does** work in the browser. Zama documents proof generation in WASM, including two thread-pool modes. Ballots are therefore encrypted *with* their ZK proof on the device.
> - Splitting a full `ClientKey` with Shamir and recombining it in JS is not DKG, because one party holds the whole key twice. Real threshold key generation and decryption are specified in the protocol docs, and the full DSK never exists anywhere.

---

## 1. Principles

| # | Principle |
|---|---|
| W1 | **Secrets stay on the device.** An SSK, DSK share or plaintext choice never leaves the module's host unencrypted. |
| W2 | **Pure modules (Proposed).** Modules perform no network I/O. The host (web app or CLI) fetches and sends data following the documented steps, so modules stay deterministic, testable and identical in browser and CLI. |
| W3 | **One codebase.** Each module is a Rust crate built as both `rlib` (used natively by the CLI and tests) and `cdylib` (WASM). |
| W4 | **Verify before use.** Modules check the EK, CRS and ballot parameters against the hashes recorded on the BBSC before using them. |
| W5 | **Pinned code.** The SHA-256 digest of every module artifact used by an election is recorded on its BBSC ([BA-02 P4](../docs/adr/Base_Architecture.md#ba-02-design-principles)). |

## 2. Modules at a glance

| Module | Used by | Life-cycle state | Secrets handled | Status |
|---|---|---|---|---|
| [**signing**](#4-module-signing) | Aided voters, authorities | Ready (keygen, registration); later to sign UserOps | SSK | 📐 |
| [**dkg**](#5-module-dkg) | Authorities, natively in the key-holder agent ([BA-08](../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent)); Core-API natively | Starting | Ephemeral HPKE key, $\mathrm{DSK}_k$ | 🚧 Signed rounds and HPKE (§5) |
| [**encryption**](#6-module-encryption) | Voters | InProgress | Plaintext choices | 🚧 Rust ballot encryption and inclusion checks (§6) |
| [**decryption**](#7-module-decryption) | Authorities, natively in the key-holder agent; Core-API natively | Finishing | $\mathrm{DSK}_k$ | 📐 (dev backend, [BA-06](../docs/adr/Base_Architecture.md#ba-06-threshold-key-backend)) |

```mermaid
flowchart LR
    subgraph Ready
        S1["signing:<br/>keygen + PoP"]
    end
    subgraph Starting
        D["dkg:<br/>rounds → DSK_k"]
    end
    subgraph InProgress
        E["encryption:<br/>ballot + proof"]
        S2["signing:<br/>sign UserOp"]
    end
    subgraph Finishing
        X["decryption:<br/>partial + proof"]
    end
    S1 --> D --> E --> S2 --> X
```

Self-pay voters skip the signing module. Their wallet signs the registration message and the ballot transaction.

Authorities never run `dkg` or `decryption` in a page served by the Interface. They use the native **key-holder agent** in `rayshomar-cli` (§9), which links the same crates as `rlib`s ([BA-08](../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent)). **Proposed:** these two crates keep a WASM target only if a use for it appears.

## 3. Shared types and conventions

Types come from the shared **`protocol` crate** (in `protocol/`, [BA-25](../docs/adr/Base_Architecture.md#ba-25-native-cli-and-repository-layout)), used by the modules, Core-API and the CLI.

| Type | Content |
|---|---|
| `ElectionContext` | `chain_id`, `bbsc_address`, `attempt`, `ballot_type`, `params_hash`, `ek_hash`, `crs_hash`, `evk_hash`, `tfhe_params`, `revote_policy`, `storage_strategy`, `tally_width`, read from the BBSC by the host; reference: the rustdoc of `protocol::fhe::ElectionContext` ([`protocol/src/fhe.rs`](../protocol/src/fhe.rs), `cargo doc -p protocol`) |
| `Credential` | `kind` (P-256 / secp256k1 / EOA) and `value` ([eligibility §1](../docs/protocols/eligibility.md#1-credentials)); reference: the rustdoc of `protocol::credential::Credential` ([`protocol/src/credential.rs`](../protocol/src/credential.rs), `cargo doc -p protocol`) |
| `EligibilityProof` | `role`, `credential`, `weight`, `leaf`, `merkle_proof`; reference: the rustdoc of `protocol::merkle::EligibilityProof` ([`protocol/src/merkle.rs`](../protocol/src/merkle.rs)) |
| `SealedSecret` | A secret (SSK or $\mathrm{DSK}_k$) in the versioned Argon2id and XChaCha20-Poly1305 envelope. DKG finalization uses the [shared codec](../protocol/src/sealed_secret.rs) ([DF-09], [data formats §7](../docs/protocols/data-formats.md#7-encryption-to-a-party-and-sealed-secrets)). |
| `BlobRef` | Large-data reference ([data formats §4](../docs/protocols/data-formats.md#4-large-data-and-blob-references)); reference: the rustdoc of `protocol::encoding::BlobRef` ([`protocol/src/encoding.rs`](../protocol/src/encoding.rs), `cargo doc -p protocol`) |

Conventions:
- **Bytes** cross the JS boundary as `Uint8Array`. **Structured values** as plain JS objects through `serde-wasm-bindgen` ([ADR-0064](../docs/adr/0064-development-conventions-and-toolchain.md)). TypeScript declarations are generated by `wasm-bindgen` from the rustdoc comments, which are the reference ([BA-01](../docs/adr/Base_Architecture.md#ba-01-decision-records-and-documentation)).
- **Errors:** every function returns `Result<T, Error>`. In JS a failure throws an `Error` with a stable `code` (e.g. `HASH_MISMATCH`, `INVALID_CHOICES`, `UNSEALING_FAILED`) and a human-readable `message`.
- **Unlocking secrets:** functions that use a `SealedSecret` also take the `unlock_key`: a passphrase, stretched with Argon2id ([ADR-0066](../docs/adr/0066-cryptographic-building-blocks.md)). **Proposed:** a WebAuthn PRF output as a later alternative in browsers. The module never stores it.

## 4. Module: signing

**Purpose.** Create and use the participant's signing key pair (SSK/SPK) for registration ([eligibility](../docs/protocols/eligibility.md)) and for authenticating UserOps on the SAC ([ballot submission §2](../docs/protocols/ballot-submission.md#2-aided-path-erc-4337)).

**Key backends** ([BA-12](../docs/adr/Base_Architecture.md#ba-12-signature-schemes)):

| Backend | Key lives in | Module's job |
|---|---|---|
| `webauthn` (preferred) | The passkey authenticator (P-256); the key never leaves it | Extract the SPK from the attestation; turn WebAuthn assertions into PoPs and SAC signatures |
| `local` | A `SealedSecret` held by the host (P-256 or secp256k1) | Generate, seal, unseal and sign |

| Function | Inputs | Output |
|---|---|---|
| `generate_keypair` | `kind` (`p256` / `secp256k1`), `wrapping_key` | `{ spk, sealed_ssk }` |
| `spk_from_webauthn` | WebAuthn attestation (COSE public key) | `spk` (P-256 `x‖y`) |
| `registration_message` | `core_instance_id`, `election_id`, `attempt_no`, `external_id`, `kind`, `credential` | `reg_msg` (bytes32, [eligibility §2](../docs/protocols/eligibility.md#2-registration-state-ready)) |
| `prove_possession` | `sealed_ssk`, `unlock_key`, `reg_msg` | `pop` |
| `pop_from_webauthn` | WebAuthn assertion with `reg_msg` as the challenge | `pop` |
| `user_op_hash` | UserOp, EntryPoint address, `chain_id` | `user_op_hash` (bytes32) |
| `sign_user_op` | `sealed_ssk`, `unlock_key`, `user_op_hash` | signature bytes |
| `signature_from_webauthn` | WebAuthn assertion with `user_op_hash` as the challenge | SAC-format signature (authenticator data, client data JSON, r, s) |
| `sac_signature` | `EligibilityProof`, signature | the UserOp `signature` field |

Errors: `UNSUPPORTED_KIND`, `UNSEALING_FAILED`, `INVALID_ATTESTATION`, `CHALLENGE_MISMATCH`.

Core-API, the CLI and the SAC accept a WebAuthn assertion only with the UP and UV flags set, `type` `webauthn.get` and the signed hash as its challenge ([EL-15](../docs/protocols/eligibility.md#1-credentials), [ADR-0066](../docs/adr/0066-cryptographic-building-blocks.md)), so hosts request user verification (`userVerification: "required"`).

**Storage.** WebAuthn keys stay in the authenticator. `local` SSKs are stored sealed by the host (IndexedDB in the browser, the CLI keystore natively).
- If an SSK is lost **before** Starting, the participant simply re-registers.
- If it is lost **after** Starting, the voter cannot use the aided path in this attempt. There is **no recovery** ([BA-19](../docs/adr/Base_Architecture.md#ba-19-credential-life-cycle)), so web apps should prefer synced passkeys.
- A passkey reused across elections makes the voter's SPK the same in each, which links their participation. Clients may create a passkey per election ([BA-27](../docs/adr/Base_Architecture.md#ba-27-accepted-v1-limitations)).
- A passkey is bound to the domain of the client that created it, so its voter can sign only through that client. `local` keys exported to the CLI, secp256k1 keys and wallets are not bound this way ([BA-26](../docs/adr/Base_Architecture.md#ba-26-client-obligations-and-portability)).

## 5. Module: dkg

> **Status:** 🚧 The [crate](dkg/src/lib.rs) implements the offline round interface and HPKE transport ([KG-08], [KG-09], [KG-19], [SM-20], [SM-27], [DF-08]). The [development backend](dkg/src/insecure_dev.rs) issues sealed shares, validates published output hashes and binds the shared outputs to the transcript ([KG-13], [DF-09]). Core-API coordinates native no-chain ceremonies and checks committed artifacts before unlocking. The key-holder agent loop is #44.

**Purpose.** Let an authority take part in distributed key generation and keep its DSK share safe. The protocol is pluggable ([BA-06](../docs/adr/Base_Architecture.md#ba-06-threshold-key-backend)): development uses the `insecure-dev` backend until a production backend is chosen ([BA-06](../docs/adr/Base_Architecture.md#ba-06-threshold-key-backend)). It runs **natively in the authority's key-holder agent** ([BA-08](../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent)). This module implements the interface from [key generation §3](../docs/protocols/key-generation.md#3-module-interface).

| Function | Inputs | Output |
|---|---|---|
| `dkg_init` | DKG session parameters, own index, backend and SSK signer | `state`, round-0 message (signed approval with ephemeral encryption key) |
| `dkg_round` / `dkg_round_with_publisher` | `state`, backend, the round's messages, SSK signer, and for a dealer upload a host publisher | Updated `state`, outgoing messages or `done`; the publisher supplies the EvK's IPFS URI before its reference is signed |
| Backend `finalize` | Completed `state`, passphrase and a host fetcher for referenced public objects | `{ sealed_dsk, public_outputs, transcript_hash }` after checking the fetched EvK's size and hash |
| `dkg_blame` | `state` | misbehaving parties with evidence |
| `check_public_outputs` | Local public outputs, published EK, EvK and CRS hashes | Success or the mismatched artifact |
| `export_backup` | `sealed_dsk`, `unlock_key`, `passphrase` | Backup file in the sealed-secret envelope, bound to `session_id`, party index and `backend_id` ([KG-20](../docs/protocols/key-generation.md#6-storing-dsk-shares)) |
| `import_backup` | backup file, `passphrase`, `wrapping_key` | `sealed_dsk` |

**Agent loop:**
1. Read parameters from the BBSC through the authority's own RPC endpoint ([BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)). Check that the authority's SPK is in the party list; show all parties' SPK fingerprints ([data formats §3](../docs/protocols/data-formats.md#3-hashing-and-domain-separation)) for the out-of-band comparison and ask the authority to compare all 32 digits ([ADR-0072](../docs/adr/0072-spk-fingerprint-and-webauthn-signature-rules.md)), and, for approval, the election parameters $\mathcal{P}$ decoded from the configuration (ballot type and parameters, window, re-voting policy, ballot cap, deadlines, labels) with the verifier set, *q* and `min_counted` ([BA-21](../docs/adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters)).
2. `dkg_init`, whose round-0 message signs `config_hash` and the approved verifier parameters, then post the message.
3. Each round: fetch the round's messages, check their on-chain hashes, advance the backend, then post the outputs. The development dealer uploads the EvK to IPFS before signing its broadcast, including in calldata and storage elections.
4. Fetch the EvK through the signed reference, finalize the backend, store `sealed_dsk`, and check the published key hashes.

`state` is serializable, so the agent can resume after a restart. Its local snapshot includes the ephemeral private key and opaque backend state and is kept in authenticated encrypted storage. The shared finalization result and decryption interface keep dealer-specific data behind the selected backend.

**Storage.** `sealed_dsk` is stored in the agent's encrypted keystore (unlocked with a passphrase; the OS keychain later, [ADR-0066](../docs/adr/0066-cryptographic-building-blocks.md)). The authority SHOULD keep a **passphrase-encrypted backup** offline (`export_backup`) and MUST delete it when the attempt ends ([BA-08](../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent)). Losing both reduces the number of available key holders (security model T8). A stolen backup is protected only by its passphrase (T20).

The native `insecure-dev` backend is opt-in. The [release feature gate](../scripts/release-features.sh) rejects a release dependency graph containing it ([KG-14], BA-06).

## 6. Module: encryption

> **Status:** 🚧 The [Rust `encryption` crate](encryption/src/lib.rs) checks the context, encrypts and proves `single_choice/v1` ballots, builds signed no-chain requests and compares saved hashes with board records. See `cargo doc -p encryption` for the Rust API. Browser bindings and hosting integration are #48. EVM transaction construction is #54.

**Purpose.** Turn the voter's choices into a verifiable encrypted ballot and help the host submit and confirm it.

| Function | Inputs | Output |
|---|---|---|
| `check_context` | `ElectionContext`, EK bytes, CRS bytes, ballot parameters | OK, or an error for mismatched or invalid election inputs |
| `validate_choices` | ballot type, parameters, `weight`, choices | OK, or `INVALID_CHOICES` with the reason |
| `encrypt_ballot` | EK, CRS, ballot type, parameters, `weight`, choices, `chain_id`, `bbsc_address`, `leaf` | `{ ct, payload_hash }`: a proven compact ciphertext list bound to the metadata, safe-serialized |
| `payload_hash` | Serialized ciphertext | Keccak-256 commitment |
| `no_chain_submission` | Attempt ID, request fields, client signing operation | JSON-serializable signed no-chain ballot request |
| `ballot_call` | `ElectionContext`, `leaf`, `ct` | BBSC call data: `submitBallot` for aided, `submitBallotDirect` (+ Merkle proof) for self-pay |
| `build_user_op` | SAC, nonce, call data, PSC data, gas fields | unsigned UserOp (signed with the [signing module](#4-module-signing)) |
| `check_inclusion` | BBSC ballot record(s) for `leaf`, `payload_hash` | `included` / `mismatch` / `missing` |

`encrypt_ballot` checks the frozen election inputs and validates choices through the registry's encoder. Invalid ballots would otherwise be silently zeroed at tally time ([BA-04](../docs/adr/Base_Architecture.md#ba-04-homomorphic-sanitization)). Proofs use `ZkComputeLoad::Verify`, which keeps proving light on the device ([BA-09](../docs/adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets)). On `wasm32-unknown-unknown`, each ballot gets fresh randomness from the host's Web Crypto API.

**Benaloh hook.** A cast-as-intended "audit this encryption" mode is planned after v1 ([BA-05](../docs/adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width)). The module keeps encoding, encryption and proving as separate internal steps so that mode can be added without changing the external API. TFHE-rs supports the deterministic, seeded encryption of a proven list that the mode needs (`build_with_proof_packed_seeded`, in Rust and JS; [BA-05](../docs/adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width)).

**Host flow (aided)** ([full protocol](../docs/protocols/ballot-submission.md#2-aided-path-erc-4337)):
1. Read the `ElectionContext` from the BBSC; fetch the EK and CRS; `check_context`.
2. The voter chooses; `validate_choices`; `encrypt_ballot`.
3. **Save** `ct` and `payload_hash` locally.
4. `ballot_call` → `build_user_op`. The ballot bytes always go on chain, never to IPFS ([BA-11](../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability)). Get the nonce from the EntryPoint with key `H(leaf)`. Sign with the signing module.
5. Get a time-limited bundler API key from Core-API (through the Interface); send the UserOp to Core-API's bundler endpoint, which pre-verifies it and forwards it to a NaaS bundler ([BA-13](../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)). Any other compatible bundler also works; clients should offer at least two ([client obligations §4](../docs/protocols/client-obligations.md#4-submission-paths)). Keep the signed submission receipt it returns; without one, submit through another bundler ([BA-26](../docs/adr/Base_Architecture.md#ba-26-client-obligations-and-portability)).
6. Wait for the receipt and get the transaction hash.
7. Read the BBSC record from the chain, not through Core-API's API, and call `check_inclusion`. Show the result and, later, the ballot's status. In a browser this read goes through the page's RPC endpoint, so also show a **receipt**: the payload hash and the transaction hash, copyable, so the voter can look them up with a tool of their choice, e.g. `rayshomar-cli check-ballot` ([client obligations §5](../docs/protocols/client-obligations.md#5-receipts-and-inclusion)).

For **self-pay**, step 4 builds a transaction from `ballot_call` and step 5 sends it through the voter's wallet (EIP-1193).

In **no-chain mode**, the host uses chain zero and the attempt's board ID. It builds the request with `no_chain_submission`, signs the supplied digest on the voter's device, and serializes the returned request as JSON for Core-API. See [ballot submission §7](../docs/protocols/ballot-submission.md#7-no-chain-mode).

**Performance.** Building the ZK proof is the most expensive client-side step. TFHE-rs offers two browser parallelism modes:
- *cross-origin isolated*: `SharedArrayBuffer` + `initThreadPool`; needs COOP/COEP headers;
- *cross-origin worker*: a service-worker pool; needs no special headers, but its `coordinator.js` must be served from the web root.

The web app should show progress. The target proof time, the device class and the ballot-size limits per type are set by benchmarks before v1, and the hosting requirements above are published as client obligations ([BA-09](../docs/adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets)).

## 7. Module: decryption

**Purpose.** Let an authority contribute its partial decryption of the cipher tally ([threshold decryption](../docs/protocols/threshold-decryption.md)).

> **Status:** 🚧 The [shared interface](decryption/src/lib.rs) supplies backend-neutral tally and partial types. The [native development crate](decryption/src/insecure_dev.rs) implements partial creation, public verification and tally recovery. The tally shape bounds its entry count before hashing or signing. The agent's context and attestation checks are #44, Core Finishing is #42 and the verifier flow is #45. The development proof exposes the key once a threshold of shares is public. See [threshold decryption §1.1](../docs/protocols/threshold-decryption.md#11-development-proof).

| Function | Inputs | Output |
|---|---|---|
| `check_tally_context` | `ElectionContext`, counted-ballot list, ballot records, cipher-tally `BlobRef` + bytes | OK, or a reason. Checks the hash, that the counted list has at least `min_counted` entries, at most one per leaf, the tally's shape, and that the recorded width is at least the minimum computed from the leaf list ([BA-05](../docs/adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width)). Whether the flags behind the list are right is checked by the verifiers ([BA-22](../docs/adr/Base_Architecture.md#ba-22-tally-attestations)). |
| `check_decryption_window` | `ElectionContext`, BBSC decryption state, `tally_hash`, approved verifier set | OK only if the window is open for exactly this `tally_hash`, i.e. *q* attestations from the approved verifier set exist ([BA-22](../docs/adr/Base_Architecture.md#ba-22-tally-attestations)) |
| `partial_decrypt` | Sealed share, passphrase, session-bound cipher tally and party signer | Signed party share |
| `verify_partial` | $\mathrm{VK}_k$, party index, session-bound cipher tally and signed share | bool |
| `combine` | Approved DKG outputs and threshold, cipher tally and distinct signed shares | Plaintext tally |
| `decode_result` | ballot type, parameters, plaintext tally | result JSON |

Recomputing the homomorphic tally is done by the **verifiers** the authorities approved, who re-verify every ballot and attest on chain ([BA-22](../docs/adr/Base_Architecture.md#ba-22-tally-attestations)). The agent reads the state for both checks through the authority's own RPC endpoint ([BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)). `partial_decrypt` MUST be called only after both `check_tally_context` and `check_decryption_window` succeed. This protects against the decryption-oracle attack ([security model T18](../docs/security-model.md#4-threats-and-mitigations)). Core-API's partial is posted first; the agent waits for it ([BA-23](../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)). The agent posts its partial with its leaf, through a bundler its operator chooses, with fallbacks, never only through Core-API's endpoint ([BA-13](../docs/adr/Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship), [BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)).

## 8. Building and serving

**Crate layout** ([BA-25](../docs/adr/Base_Architecture.md#ba-25-native-cli-and-repository-layout)):
```
Cargo.toml                 workspace (edition 2024 implies resolver 3, a superset of resolver 2: native and wasm32 targets)
src/                       Core-API (workspace root crate; skeleton today)
protocol/                  shared types (ids, credential, encoding), ballot types (ballot), Merkle (merkle),
                           signatures (signature), TFHE objects and ballot verification (fhe)
wasm/signing/              rlib + cdylib
wasm/dkg/                  rlib + cdylib  (backends behind features)
wasm/encryption/           rlib + cdylib
wasm/decryption/           rlib + cdylib
cli/                       rayshomar-cli (native binary using the rlibs)
wasm-dist/                 build output (git-ignored)
```

- Pure logic lives in the `rlib`. The `wasm-bindgen` exports sit in a thin layer compiled only for `wasm32`.
- `protocol` features: `client` (default, builds for `wasm32`) has the TFHE parameters, safe (de)serialization and the plaintext side of the ballot types (`protocol::ballot`: parameters, `encode`, `validate`, the shape, the tally width, `decode`); `server` (native only) adds ballot verification and the homomorphic side (`Valid`, sanitization, widening, tally); `test-keys` adds local keys for tests.
- **TFHE-rs features (WASM):** the integer client API, `zk-pok`, and the client JS/WASM API features listed in TFHE-rs's *JS on WASM API* guide. The browser API covers key handling, encryption, decryption and proofs, **not** homomorphic computation, which stays native (Core-API, CLI).
- **RNG:** `getrandom` must use its browser backend (the configuration is version-specific).
- **Targets:** `wasm-pack build --target web` for browsers, `--target nodejs` for tests. Release builds of TFHE-rs for WASM are slow, so use `--dev` while iterating.
- **Development ceremony and tally recovery:** use the native `insecure-dev` feature. Core-API forwards its feature to the DKG crate and gates the single-attestation allowance on it. The optimized FHE CI job exercises the in-process ceremony and recovery through the decryption crate. Release builds use the default graph, checked with `scripts/release-features.sh` ([KG-14], BA-06). See [README](README.md#native-development-ceremony) for the local commands.
- **TFHE-rs version and parameter set** are recorded on the BBSC, and modules MUST be built with the same version Core-API uses ([data formats §1](../docs/protocols/data-formats.md#1-principles)).

**Serving and pinning:**
1. CI builds every module reproducibly in a pinned toolchain image, so anyone can rebuild and compare. The maintainers publish a **signed release manifest** with the SHA-256 of each artifact (`.wasm`, JS glue, CLI and agent binaries) and the approved backend IDs ([BA-24](../docs/adr/Base_Architecture.md#ba-24-signed-release-manifest); format in [data formats §8](../docs/protocols/data-formats.md#8-release-manifest)).
2. Core-API serves artifacts to authenticated Main APIs at `/v1/wasm/<module>/<version>/<file>` ([ADR-0064](../docs/adr/0064-development-conventions-and-toolchain.md)) with their digests.
3. Web apps load them with Subresource Integrity (`integrity="sha256-…"`).
4. At Starting, Core-API writes the digests to the BBSC, taken only from a signed manifest. Agents, the CLI and auditors check them against the manifest; key-holder agents refuse unknown digests or backend IDs.

## 9. Local use: `rayshomar-cli`

`rayshomar-cli` ([BA-25](../docs/adr/Base_Architecture.md#ba-25-native-cli-and-repository-layout)) is a native binary built from the same crates. It lets participants take part without the Interface, auditors verify an election, and developers test end to end.

| Command (Proposed) | What it does |
|---|---|
| `keygen --kind p256\|secp256k1` | Create an SSK/SPK in the local encrypted keystore |
| `register --election … --external-id …` | Register the credential and PoP directly with Core-API using a one-time token ([BA-18](../docs/adr/Base_Architecture.md#ba-18-registration-and-eligibility)); voters may instead output them for upload through the Interface, authorities may not ([BA-08](../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent)) |
| `vote --rpc … --bbsc … --choices … [--self-pay]` | The full voting flow of §6, aided (bundler + API key) or self-pay (local wallet key) |
| `check-ballot --rpc … --bbsc … --payload-hash … [--receipt …]` | Look up a ballot record and its status by payload hash, through the RPC endpoint given: the voter's independent receipt check ([client obligations §5](../docs/protocols/client-obligations.md#5-receipts-and-inclusion)). With a submission receipt, it checks Core-API's signature and reports a ballot missing despite the receipt ([BA-26](../docs/adr/Base_Architecture.md#ba-26-client-obligations-and-portability)) |
| `dkg join --rpc … --bundler … --bbsc …` | Key-holder agent: check the party list, show fingerprints, approve the verifier set, take part in key generation, submitting through the bundlers given ([BA-08](../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent), [BA-21](../docs/adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters), [BA-10](../docs/adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)) |
| `decrypt --rpc … --bundler … --bbsc …` | Key-holder agent: check the attestations from the approved verifiers and `min_counted`, then post a partial decryption through the bundlers given |
| `verify-tally --rpc … --bbsc …` | Re-verify every ballot that can affect the counted list, rebuild the list, recompute the sanitized cipher tally from on-chain ballots and the EvK in the canonical computation ([ADR-0071](../docs/adr/0071-canonical-tally-computation.md)) after its self-test, which also reports whether the platform is listed ([ballot types §1.6](../docs/protocols/ballot-types.md#16-tally-platforms)), and compare both with the posted ones ([BA-22](../docs/adr/Base_Architecture.md#ba-22-tally-attestations)) |
| `attest-tally --rpc … --bbsc …` | For approved verifiers: run `verify-tally` and, on a match, post the attestation as a transaction from the verifier's own account ([BA-22](../docs/adr/Base_Architecture.md#ba-22-tally-attestations), [ADR-0067](../docs/adr/0067-bulletin-board-and-life-cycle.md)); pin the off-chain objects fetched ([BA-11](../docs/adr/Base_Architecture.md#ba-11-data-storage-and-availability)) |
| `attest-result --rpc … --bbsc …` | For approved verifiers: verify every posted partial, combine *t* valid ones, decode and post `attestResult` ([BA-23](../docs/adr/Base_Architecture.md#ba-23-partial-decryption-and-attested-results)); pin the partials fetched |
| `verify --rpc … --bbsc …` | Full audit: leaf list → root, ballot proofs and flags, counted list, minimum tally width, `verify-tally`, partial proofs, combine, result. Checks the WASM digests and `backend_id` against the signed release manifest and re-verifies the DKG transcript ([BA-05](../docs/adr/Base_Architecture.md#ba-05-ballot-types-and-tally-width), [BA-24](../docs/adr/Base_Architecture.md#ba-24-signed-release-manifest)). |
| `inspect --rpc … --bbsc …` | Print the election's on-chain state |

For **testing**, the CLI drives complete elections against a local Anvil chain or Core-API in no-chain mode.

## 10. Testing
- **Unit tests** run natively on the `rlib`s (fast; no browser).
- **Browser tests** of the bindings with `wasm-bindgen-test` in a headless browser.
- **Cross-implementation vectors:** Merkle roots versus OpenZeppelin's JS implementation; hashes and ABI encodings versus Solidity (consumed by `forge` tests); ballots encrypted in WASM, verified by Core-API.
- **End to end:** CLI + Anvil + Core-API.

The ballot encryption conformance case runs the Rust crate under Node.js and verifies the result natively. Use a Node.js version with Web Crypto and `wasm-bindgen-cli` matching `wasm-bindgen` in `Cargo.lock`.

```sh
cargo build -p encryption --release --target wasm32-unknown-unknown --example wasm_ballot
wasm-bindgen --target nodejs --out-dir target/wasm-ballot-conformance \
  "${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release/examples/wasm_ballot.wasm"
WASM_BALLOT_TEST_MODULE="$PWD/target/wasm-ballot-conformance/wasm_ballot.js" \
  cargo test -p rayshomar-core --release --features insecure-dev --test scheduler \
  client_ballot_produced_on_wasm_verifies_natively -- --ignored
```

## 11. Open questions
- ❓ Packaging of the key-holder agent for desktop platforms. The agent runs all DKG rounds on its own after the round-0 approval; a fully unattended mode is deferred after v1 ([BA-08](../docs/adr/Base_Architecture.md#ba-08-native-key-holder-agent), [ADR-0068](../docs/adr/0068-v1-scope-archive-and-retention.md)).
- ❓ Maximum ballot size feasible on low-end phones, and the device target: set by benchmarks before v1 ([BA-09](../docs/adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets)).
