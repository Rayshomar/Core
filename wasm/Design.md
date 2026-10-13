# WASM Modules — Design

> **Status:** 📐 Designed (no module implemented yet) · **Scope:** client-side cryptography modules and the `rayshomar-cli` that reuses them · **Last updated:** 2026-10-12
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
| W5 | **Pinned code.** The SHA-256 digest of every module artifact used by an election is recorded on its BBSC ([ADR-0003 P4](../docs/adr/0003-core-design-principles.md)). |

## 2. Modules at a glance

| Module | Used by | Life-cycle state | Secrets handled | Status |
|---|---|---|---|---|
| [**signing**](#4-module-signing) | Aided voters, authorities | Ready (keygen, registration); later to sign UserOps | SSK | 📐 |
| [**dkg**](#5-module-dkg) | Authorities, natively in the key-holder agent ([ADR-0032](../docs/adr/0032-native-key-holder-agent.md)); Core-API natively | Starting | $\mathrm{DSK}_k$ | 📐 (dev backend, [ADR-0016](../docs/adr/0016-develop-on-insecure-dev-backend.md)) |
| [**encryption**](#6-module-encryption) | Voters | InProgress | Plaintext choices | 📐 |
| [**decryption**](#7-module-decryption) | Authorities, natively in the key-holder agent; Core-API natively | Finishing | $\mathrm{DSK}_k$ | 📐 (dev backend, [ADR-0016](../docs/adr/0016-develop-on-insecure-dev-backend.md)) |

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

Authorities never run `dkg` or `decryption` in a page served by the Interface. They use the native **key-holder agent** in `rayshomar-cli` (§9), which links the same crates as `rlib`s ([ADR-0032](../docs/adr/0032-native-key-holder-agent.md)). **Proposed:** these two crates keep a WASM target only if a use for it appears.

## 3. Shared types and conventions

Types come from the shared **`protocol` crate** (in `protocol/`, [ADR-0029](../docs/adr/0029-repository-layout.md)), used by the modules, Core-API and the CLI.

| Type | Content |
|---|---|
| `ElectionContext` | `chain_id`, `bbsc_address`, `attempt`, `ballot_type`, `params_hash`, `ek_hash`, `crs_hash`, `evk_hash`, `revote_policy`, `storage_strategy`, `tally_width`, read from the BBSC by the host |
| `Credential` | `kind` (P-256 / secp256k1 / EOA) and `value` ([eligibility §1](../docs/protocols/eligibility.md#1-credentials)) |
| `EligibilityProof` | `role`, `credential`, `weight`, `leaf`, `merkle_proof` |
| `SealedSecret` | A secret (SSK or $\mathrm{DSK}_k$) encrypted under a host-provided wrapping key, with a version header |
| `BlobRef` | Large-data reference ([data formats §4](../docs/protocols/data-formats.md#4-large-data-and-blob-references)) |

Conventions:
- **Bytes** cross the JS boundary as `Uint8Array`. **Structured values** as plain JS objects (**Proposed:** `serde-wasm-bindgen`). TypeScript declarations are generated by `wasm-bindgen` from the rustdoc comments, which are the reference ([ADR-0002](../docs/adr/0002-documentation-structure.md)).
- **Errors:** every function returns `Result<T, Error>`. In JS a failure throws an `Error` with a stable `code` (e.g. `HASH_MISMATCH`, `INVALID_CHOICES`, `UNSEALING_FAILED`) and a human-readable `message`.
- **Unlocking secrets:** functions that use a `SealedSecret` also take the `unlock_key`. **Proposed:** the key is derived from a WebAuthn PRF output or a passphrase. The module never stores it.

## 4. Module: signing

**Purpose.** Create and use the participant's signing key pair (SSK/SPK) for registration ([eligibility](../docs/protocols/eligibility.md)) and for authenticating UserOps on the SAC ([ballot submission §2](../docs/protocols/ballot-submission.md#2-aided-path-erc-4337)).

**Key backends** ([ADR-0010](../docs/adr/0010-signature-schemes-p256-and-secp256k1.md)):

| Backend | Key lives in | Module's job |
|---|---|---|
| `webauthn` (preferred) | The passkey authenticator (P-256); the key never leaves it | Extract the SPK from the attestation; turn WebAuthn assertions into PoPs and SAC signatures |
| `local` | A `SealedSecret` held by the host (P-256 or secp256k1) | Generate, seal, unseal and sign |

| Function | Inputs | Output |
|---|---|---|
| `generate_keypair` | `kind` (`p256` / `secp256k1`), `wrapping_key` | `{ spk, sealed_ssk }` |
| `spk_from_webauthn` | WebAuthn attestation (COSE public key) | `spk` (P-256 `x‖y`) |
| `registration_message` | `core_instance_id`, `election_id`, `external_id`, `credential` | `reg_msg` (bytes32) |
| `prove_possession` | `sealed_ssk`, `unlock_key`, `reg_msg` | `pop` |
| `pop_from_webauthn` | WebAuthn assertion with `reg_msg` as the challenge | `pop` |
| `user_op_hash` | UserOp, EntryPoint address, `chain_id` | `user_op_hash` (bytes32) |
| `sign_user_op` | `sealed_ssk`, `unlock_key`, `user_op_hash` | signature bytes |
| `signature_from_webauthn` | WebAuthn assertion with `user_op_hash` as the challenge | SAC-format signature (authenticator data, client data JSON, r, s) |
| `sac_signature` | `EligibilityProof`, signature | the UserOp `signature` field |

Errors: `UNSUPPORTED_KIND`, `UNSEALING_FAILED`, `INVALID_ATTESTATION`, `CHALLENGE_MISMATCH`.

**Storage.** WebAuthn keys stay in the authenticator. `local` SSKs are stored sealed by the host (IndexedDB in the browser, the CLI keystore natively).
- If an SSK is lost **before** Starting, the participant simply re-registers.
- If it is lost **after** Starting, the voter cannot use the aided path in this attempt. There is **no recovery** ([ADR-0021](../docs/adr/0021-credential-lifecycle.md)), so web apps should prefer synced passkeys.
- A passkey reused across elections makes the voter's SPK the same in each, which links their participation. Clients may create a passkey per election ([ADR-0047](../docs/adr/0047-accepted-v1-limitations.md)).
- A passkey is bound to the domain of the client that created it, so its voter can sign only through that client. `local` keys exported to the CLI, secp256k1 keys and wallets are not bound this way ([ADR-0063](../docs/adr/0063-client-portability-and-conformance.md)).

## 5. Module: dkg

**Purpose.** Let an authority take part in distributed key generation and keep its DSK share safe. The protocol is pluggable ([ADR-0005](../docs/adr/0005-pluggable-threshold-key-protocol.md)): development uses the `insecure-dev` backend until a production backend is chosen ([ADR-0016](../docs/adr/0016-develop-on-insecure-dev-backend.md)). It runs **natively in the authority's key-holder agent** ([ADR-0032](../docs/adr/0032-native-key-holder-agent.md)). This module implements the interface from [key generation §3](../docs/protocols/key-generation.md#3-module-interface).

| Function | Inputs | Output |
|---|---|---|
| `dkg_init` | DKG parameters (session, backend, TFHE parameters, parties, *t*), own index, SSK signer | `state`, round-0 message (ephemeral encryption key, signed) |
| `dkg_round` | `state`, the round's messages addressed to this party | `state`, outgoing message(s) or `done` |
| `dkg_finalize` | `state`, `wrapping_key` | `{ sealed_dsk, public_outputs, transcript_hash }` |
| `dkg_blame` | `state` | misbehaving parties with evidence |
| `check_public_outputs` | own `public_outputs`, `ElectionContext` | OK, or `HASH_MISMATCH` |
| `export_backup` | `sealed_dsk`, `unlock_key`, `passphrase` | Passphrase-encrypted backup file (memory-hard key derivation + authenticated encryption, bound to `session_id` and party index) |
| `import_backup` | backup file, `passphrase`, `wrapping_key` | `sealed_dsk` |

**Agent loop:**
1. Read parameters from the BBSC through the authority's own RPC endpoint ([ADR-0035](../docs/adr/0035-no-chain-mode-for-tests-only.md)). Check that the authority's SPK is in the party list; show all parties' SPK fingerprints for the out-of-band comparison, and, for approval, the election parameters $\mathcal{P}$ decoded from the configuration (ballot type and parameters, window, re-voting policy, ballot cap, deadlines, labels) with the verifier set, *q* and `min_counted` ([ADR-0034](../docs/adr/0034-authorities-approve-verifiers.md), [ADR-0061](../docs/adr/0061-authorities-approve-the-election-parameters.md)).
2. `dkg_init`, whose round-0 message signs `config_hash` and the approved verifier parameters, then post the message.
3. Each round: fetch the round's messages, check their on-chain hashes, `dkg_round`, post the outputs.
4. `dkg_finalize`, store `sealed_dsk`, `check_public_outputs` once Core publishes the key references.

`state` is serializable, so the agent can resume after a restart.

**Storage.** `sealed_dsk` is stored in the agent's encrypted keystore (**Proposed:** unlocked with a passphrase, the OS keychain or a hardware key). The authority SHOULD keep a **passphrase-encrypted backup** offline (`export_backup`) and MUST delete it when the attempt ends ([ADR-0019](../docs/adr/0019-passphrase-encrypted-share-backups.md)). Losing both reduces the number of available key holders (security model T8). A stolen backup is protected only by its passphrase (T20).

The `insecure-dev` backend exists only behind a non-default build feature and MUST NOT be present in released artifacts.

## 6. Module: encryption

**Purpose.** Turn the voter's choices into a verifiable encrypted ballot and help the host submit and confirm it.

| Function | Inputs | Output |
|---|---|---|
| `check_context` | `ElectionContext`, EK bytes, CRS bytes, ballot parameters | OK, or `HASH_MISMATCH` |
| `validate_choices` | ballot type, parameters, `weight`, choices | OK, or `INVALID_CHOICES` with the reason |
| `encrypt_ballot` | EK, CRS, ballot type, parameters, `weight`, choices, `chain_id`, `bbsc_address`, `leaf` | `{ ct, payload_hash }`: a proven compact ciphertext list bound to the metadata, safe-serialized |
| `ballot_call` | `ElectionContext`, `leaf`, `ct` | BBSC call data: `submitBallot` for aided, `submitBallotDirect` (+ Merkle proof) for self-pay |
| `build_user_op` | SAC, nonce, call data, PSC data, gas fields | unsigned UserOp (signed with the [signing module](#4-module-signing)) |
| `check_inclusion` | BBSC ballot record(s) for `leaf`, `payload_hash` | `included` / `mismatch` / `missing` |

`encrypt_ballot` runs `validate_choices` itself and refuses invalid choices. Invalid ballots would otherwise be silently zeroed at tally time ([ADR-0004](../docs/adr/0004-homomorphic-ballot-sanitization.md)). Proofs use `ZkComputeLoad::Verify`, which keeps proving light on the device ([ADR-0031](../docs/adr/0031-zk-compute-load-verify.md)).

**Benaloh hook.** A cast-as-intended "audit this encryption" mode is planned after v1 ([ADR-0025](../docs/adr/0025-v1-ballot-feature-scope.md)). The module keeps encoding, encryption and proving as separate internal steps so that mode can be added without changing the external API. TFHE-rs supports the deterministic, seeded encryption of a proven list that the mode needs (`build_with_proof_packed_seeded`, in Rust and JS; [ADR-0058](../docs/adr/0058-seeded-encryption-for-benaloh.md)).

**Host flow (aided)** ([full protocol](../docs/protocols/ballot-submission.md#2-aided-path-erc-4337)):
1. Read the `ElectionContext` from the BBSC; fetch the EK and CRS; `check_context`.
2. The voter chooses; `validate_choices`; `encrypt_ballot`.
3. **Save** `ct` and `payload_hash` locally.
4. `ballot_call` → `build_user_op`. The ballot bytes always go on chain, never to IPFS ([ADR-0042](../docs/adr/0042-ballots-stay-on-chain.md)). Get the nonce from the EntryPoint with key `H(leaf)`. Sign with the signing module.
5. Get a time-limited bundler API key from Core-API (through the Interface); send the UserOp to Core-API's bundler endpoint, which pre-verifies it and forwards it to a NaaS bundler ([ADR-0026](../docs/adr/0026-erc4337-infrastructure.md)). Any other compatible bundler also works; clients should offer at least two ([client obligations §4](../docs/protocols/client-obligations.md#4-submission-paths)). Keep the signed submission receipt it returns; without one, submit through another bundler ([ADR-0062](../docs/adr/0062-signed-submission-receipts.md)).
6. Wait for the receipt and get the transaction hash.
7. Read the BBSC record from the chain, not through Core-API's API, and call `check_inclusion`. Show the result and, later, the ballot's status. In a browser this read goes through the page's RPC endpoint, so also show a **receipt**: the payload hash and the transaction hash, copyable, so the voter can look them up with a tool of their choice, e.g. `rayshomar-cli check-ballot` ([client obligations §5](../docs/protocols/client-obligations.md#5-receipts-and-inclusion)).

For **self-pay**, step 4 builds a transaction from `ballot_call` and step 5 sends it through the voter's wallet (EIP-1193).

**Performance.** Building the ZK proof is the most expensive client-side step. TFHE-rs offers two browser parallelism modes:
- *cross-origin isolated*: `SharedArrayBuffer` + `initThreadPool`; needs COOP/COEP headers;
- *cross-origin worker*: a service-worker pool; needs no special headers, but its `coordinator.js` must be served from the web root.

The web app should show progress. The target proof time, the device class and the ballot-size limits per type are set by benchmarks before v1, and the hosting requirements above are published as client obligations ([ADR-0048](../docs/adr/0048-performance-targets-before-v1.md)).

## 7. Module: decryption

**Purpose.** Let an authority contribute its partial decryption of the cipher tally ([threshold decryption](../docs/protocols/threshold-decryption.md)).

| Function | Inputs | Output |
|---|---|---|
| `check_tally_context` | `ElectionContext`, counted-ballot list, ballot records, cipher-tally `BlobRef` + bytes | OK, or a reason. Checks the hash, that the counted list has at least `min_counted` entries, at most one per leaf, the tally's shape, and that the recorded width is at least the minimum computed from the leaf list ([ADR-0043](../docs/adr/0043-everyone-checks-tally-width.md)). Whether the flags behind the list are right is checked by the verifiers ([ADR-0033](../docs/adr/0033-attestations-re-verify-every-ballot.md)). |
| `check_decryption_window` | `ElectionContext`, BBSC decryption state, `tally_hash`, approved verifier set | OK only if the window is open for exactly this `tally_hash`, i.e. *q* attestations from the approved verifier set exist ([ADR-0034](../docs/adr/0034-authorities-approve-verifiers.md)) |
| `partial_decrypt` | `sealed_dsk`, `unlock_key`, cipher tally, `session_id` | `{ share, proof }` |
| `verify_partial` | $\mathrm{VK}_k$, cipher tally, `share`, `proof` | bool |
| `combine` | ≥ *t* valid shares | plaintext tally |
| `decode_result` | ballot type, parameters, plaintext tally | result JSON |

Recomputing the homomorphic tally is done by the **verifiers** the authorities approved, who re-verify every ballot and attest on chain ([ADR-0018](../docs/adr/0018-tally-attestations-before-decryption.md), [ADR-0033](../docs/adr/0033-attestations-re-verify-every-ballot.md)). The agent reads the state for both checks through the authority's own RPC endpoint ([ADR-0035](../docs/adr/0035-no-chain-mode-for-tests-only.md)). `partial_decrypt` MUST be called only after both `check_tally_context` and `check_decryption_window` succeed. This protects against the decryption-oracle attack ([security model T18](../docs/security-model.md#4-threats-and-mitigations)). Core-API's partial is posted first; the agent waits for it ([ADR-0037](../docs/adr/0037-core-partial-first-attested-results.md)). The agent posts its partial with its leaf, through a bundler its operator chooses, with fallbacks, never only through Core-API's endpoint ([ADR-0049](../docs/adr/0049-party-bound-calls-write-once-statuses.md), [ADR-0052](../docs/adr/0052-chain-operators-and-sequencers.md)).

## 8. Building and serving

**Crate layout** ([ADR-0029](../docs/adr/0029-repository-layout.md)):
```
Cargo.toml                 workspace (resolver = "2": native and wasm32 targets)
src/                       Core-API (workspace root crate; legacy prototype today)
protocol/                  shared types, ballot types, Merkle, hashing, formats
wasm/signing/              rlib + cdylib
wasm/dkg/                  rlib + cdylib  (backends behind features)
wasm/encryption/           rlib + cdylib
wasm/decryption/           rlib + cdylib
cli/                       rayshomar-cli (native binary using the rlibs)
wasm-dist/                 build output (git-ignored)
```

- Pure logic lives in the `rlib`. The `wasm-bindgen` exports sit in a thin layer compiled only for `wasm32`.
- **TFHE-rs features (WASM):** the integer client API, `zk-pok`, and the client JS/WASM API features listed in TFHE-rs's *JS on WASM API* guide. The browser API covers key handling, encryption, decryption and proofs, **not** homomorphic computation, which stays native (Core-API, CLI).
- **RNG:** `getrandom` must use its browser backend (the configuration is version-specific).
- **Targets:** `wasm-pack build --target web` for browsers, `--target nodejs` for tests. Release builds of TFHE-rs for WASM are slow, so use `--dev` while iterating.
- **TFHE-rs version and parameter set** are recorded on the BBSC, and modules MUST be built with the same version Core-API uses ([data formats §1](../docs/protocols/data-formats.md#1-principles)).

**Serving and pinning:**
1. CI builds every module reproducibly in a pinned toolchain image, so anyone can rebuild and compare. The maintainers publish a **signed release manifest** with the SHA-256 of each artifact (`.wasm`, JS glue, CLI and agent binaries) and the approved backend IDs ([ADR-0044](../docs/adr/0044-signed-release-manifest.md)).
2. Core-API serves artifacts to authenticated Main APIs (**Proposed** path `/wasm/<module>/<version>/<file>`) with their digests.
3. Web apps load them with Subresource Integrity (`integrity="sha256-…"`).
4. At Starting, Core-API writes the digests to the BBSC, taken only from a signed manifest. Agents, the CLI and auditors check them against the manifest; key-holder agents refuse unknown digests or backend IDs.

## 9. Local use: `rayshomar-cli`

`rayshomar-cli` ([ADR-0015](../docs/adr/0015-native-cli-for-direct-participation.md)) is a native binary built from the same crates. It lets participants take part without the Interface, auditors verify an election, and developers test end to end.

| Command (Proposed) | What it does |
|---|---|
| `keygen --kind p256\|secp256k1` | Create an SSK/SPK in the local encrypted keystore |
| `register --election … --external-id …` | Register the credential and PoP directly with Core-API using a one-time token ([ADR-0030](../docs/adr/0030-cli-registration-tokens.md)); voters may instead output them for upload through the Interface, authorities may not ([ADR-0032](../docs/adr/0032-native-key-holder-agent.md)) |
| `vote --rpc … --bbsc … --choices … [--self-pay]` | The full voting flow of §6, aided (bundler + API key) or self-pay (local wallet key) |
| `check-ballot --rpc … --bbsc … --payload-hash … [--receipt …]` | Look up a ballot record and its status by payload hash, through the RPC endpoint given: the voter's independent receipt check ([client obligations §5](../docs/protocols/client-obligations.md#5-receipts-and-inclusion)). With a submission receipt, it checks Core-API's signature and reports a ballot missing despite the receipt ([ADR-0062](../docs/adr/0062-signed-submission-receipts.md)) |
| `dkg join --rpc … --bundler … --bbsc …` | Key-holder agent: check the party list, show fingerprints, approve the verifier set, take part in key generation, submitting through the bundlers given ([ADR-0032](../docs/adr/0032-native-key-holder-agent.md), [ADR-0034](../docs/adr/0034-authorities-approve-verifiers.md), [ADR-0052](../docs/adr/0052-chain-operators-and-sequencers.md)) |
| `decrypt --rpc … --bundler … --bbsc …` | Key-holder agent: check the attestations from the approved verifiers and `min_counted`, then post a partial decryption through the bundlers given |
| `verify-tally --rpc … --bbsc …` | Re-verify every ballot that can affect the counted list, rebuild the list, recompute the sanitized cipher tally from on-chain ballots and the EvK, and compare both with the posted ones ([ADR-0033](../docs/adr/0033-attestations-re-verify-every-ballot.md)) |
| `attest-tally --rpc … --bbsc …` | For approved verifiers: run `verify-tally` and, on a match, post the attestation ([ADR-0018](../docs/adr/0018-tally-attestations-before-decryption.md)); pin the off-chain objects fetched ([ADR-0057](../docs/adr/0057-verifiers-pin-and-attempt-archive.md)) |
| `attest-result --rpc … --bbsc …` | For approved verifiers: verify every posted partial, combine *t* valid ones, decode and post `attestResult` ([ADR-0037](../docs/adr/0037-core-partial-first-attested-results.md)); pin the partials fetched |
| `verify --rpc … --bbsc …` | Full audit: leaf list → root, ballot proofs and flags, counted list, minimum tally width, `verify-tally`, partial proofs, combine, result. Checks the WASM digests and `backend_id` against the signed release manifest and re-verifies the DKG transcript ([ADR-0043](../docs/adr/0043-everyone-checks-tally-width.md), [ADR-0044](../docs/adr/0044-signed-release-manifest.md)). |
| `inspect --rpc … --bbsc …` | Print the election's on-chain state |

For **testing**, the CLI drives complete elections against a local Anvil chain or Core-API in no-chain mode.

## 10. Testing
- **Unit tests** run natively on the `rlib`s (fast; no browser).
- **Browser tests** of the bindings with `wasm-bindgen-test` in a headless browser.
- **Cross-implementation vectors:** Merkle roots versus OpenZeppelin's JS implementation; hashes and ABI encodings versus Solidity (consumed by `forge` tests); ballots encrypted in WASM, verified by Core-API.
- **End to end:** CLI + Anvil + Core-API.

## 11. Open questions
- ❓ Packaging of the key-holder agent for desktop platforms, and its unattended mode (**Proposed** in [ADR-0032](../docs/adr/0032-native-key-holder-agent.md)).
- ❓ Versioned format of the share backup file.
- ❓ Maximum ballot size feasible on low-end phones, and the device target: set by benchmarks before v1 ([ADR-0048](../docs/adr/0048-performance-targets-before-v1.md)).
