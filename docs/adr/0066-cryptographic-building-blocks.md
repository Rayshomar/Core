# ADR-0066: Specify the cryptographic building blocks

- **Status:** Accepted · Refined by [ADR-0072](0072-spk-fingerprint-and-webauthn-signature-rules.md) (point 1: the SAC checks the WebAuthn indices itself)
- **Date:** 2026-10-16
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [BA-06](Base_Architecture.md#ba-06-threshold-key-backend) point 2 (how `insecure-dev` works); [BA-07](Base_Architecture.md#ba-07-core-api-key-share) point 4 (the **Proposed** separate schema is adopted); [BA-08](Base_Architecture.md#ba-08-native-key-holder-agent) point 8 and follow-up (keystore and backup format); [BA-12](Base_Architecture.md#ba-12-signature-schemes) (which WebAuthn assertions are accepted); [BA-18](Base_Architecture.md#ba-18-registration-and-eligibility) point 4 (the **Proposed** token encryption is adopted); [BA-22](Base_Architecture.md#ba-22-tally-attestations) point 1 (the **Proposed** *q* = 1 with `insecure-dev` is adopted); [BA-24](Base_Architecture.md#ba-24-signed-release-manifest) (the manifest format; who signs stays ❓)
- **Roadmap decisions:** D-06, D-09, D-10, D-11, D-13, D-14, D-22

## Context

The base architecture named the cryptographic pieces but left their concrete form **Proposed** or ❓:

- **WebAuthn.** [BA-12](Base_Architecture.md#ba-12-signature-schemes) accepts WebAuthn assertions for P-256 credentials but did not say which ones. Without a rule, an assertion made without user presence or verification, or for another purpose, could pass as a PoP or a UserOp signature.
- **Encryption to a party.** DKG point-to-point payloads are published, so they must be encrypted to the recipient ([KG-09](../protocols/key-generation.md#4-message-transport); **Proposed:** X25519 + an AEAD). Tokens in `token_only` elections were to be encrypted to the organizer ([BA-18](Base_Architecture.md#ba-18-registration-and-eligibility) point 4, **Proposed**).
- **`insecure-dev`.** [BA-06](Base_Architecture.md#ba-06-threshold-key-backend) point 2 said only that one party generates a key and simulates shares. M4 needs a precise behavior, and [BA-22](Base_Architecture.md#ba-22-tally-attestations) point 1 proposed allowing *q* = 1 with it.
- **Secrets at rest.** Core's share was to live in a schema that backups skip ([BA-07](Base_Architecture.md#ba-07-core-api-key-share) point 4, **Proposed**). The CLI keystore, the browser's `SealedSecret` and the share backups of [BA-08](Base_Architecture.md#ba-08-native-key-holder-agent) point 8 had no format.
- **Release manifest.** [BA-24](Base_Architecture.md#ba-24-signed-release-manifest) proposed JSON signed by a threshold of maintainer keys and left the format and key management ❓.

## Decision

1. **WebAuthn assertions.** An assertion is accepted only if the authenticator data has the **UP** (user present) and **UV** (user verified) flags set, the client data has `type = webauthn.get`, and its challenge equals the hash being signed (`reg_msg`, the replacement hash of [ADR-0065](0065-canonical-encodings.md), or `userOpHash`). The same rule applies in Rust (Core-API, the CLI) and in the SAC.
2. **Encryption to a party: HPKE.** Encryption to a party's public key uses HPKE (RFC 9180) in base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305. For DKG point-to-point payloads, the HPKE `info` binds `session_id`, the round and the recipient. A post-quantum hybrid stays a research item ([T33](../security-model.md#4-threats-and-mitigations)).
3. **The `insecure-dev` backend.** Core-API is the dealer:
   - it generates an ordinary TFHE key and CRS;
   - it encrypts the client key under a random key *K* and publishes the encrypted client key with the public outputs, so `combine` works from public data as with any backend;
   - it Shamir-splits *K* (*t* of *n*) and sends each party its share HPKE-encrypted (point 2);
   - a "partial" is the party's share of *K* with its signature; `combine` rebuilds *K* from *t* of them and decrypts.

   Fewer than *t* partials reveal nothing about *K*, but combining exposes the whole key, and the dealer knows it from the start. That deliberately breaks P3 and [KG-01–KG-05](../protocols/key-generation.md#2-outputs), which is acceptable only because the backend is never released ([BA-06](Base_Architecture.md#ba-06-threshold-key-backend), [KG-14](../protocols/key-generation.md#7-backends)). *q* = 1 is allowed only with `insecure-dev`.
4. **Core's share outside backups.** Core's DSK share lives in a separate DB schema (for example `core_secret`) that backup jobs exclude. `db/README.md` documents the backup configuration.
5. **One envelope for sealed secrets.** `SealedSecret`, the CLI keystore and share backups use one versioned envelope: Argon2id, with its parameters in the header, and XChaCha20-Poly1305. The header carries the version and the kind. Share backups bind `session_id`, the party index and `backend_id` as associated data. Unlocking is by passphrase first; the OS keychain comes later.
6. **Release manifest.**
   - Canonical JSON (RFC 8785) listing every artifact (name, SHA-256, size), the CLI and agent binaries, the approved backend IDs, and the protocol and TFHE-rs versions.
   - Detached Ed25519 signatures. A manifest is valid with signatures by *k* of *m* trusted maintainer keys.
   - The trust lists are configured in Core-API and built into the CLI.
   - A development key signs development manifests and is never in a release trust list.
   - Who signs stays ❓ (governance, [BA-03](Base_Architecture.md#ba-03-paper-properties-and-notation)).
7. **Tokens in `token_only` elections.** Core-API returns the registration tokens HPKE-encrypted (point 2) to an X25519 public key the organizer supplies, so the Interface relays them without reading them.

## Consequences

- **Positive:**
  - Each primitive is a standard construction with existing Rust implementations, specified once and reused (HPKE for DKG payloads, dealer shares and tokens; one envelope for every secret at rest).
  - Assertions without user verification, or made for another purpose, cannot be replayed as a PoP or a UserOp signature.
  - `insecure-dev` exercises the real interface (rounds, HPKE transport, partials, `combine`) with a simple, honest construction.
  - Routine backups never hold Core's share; manifests are reproducible byte for byte and checkable offline.
- **Negative:**
  - Authenticators that cannot do user verification cannot be used for passkey voting.
  - X25519 is not post-quantum (T33 unchanged).
  - A forgotten passphrase loses the keystore or backup, and a weak one exposes it (T20).
  - The backup exclusion is operational: each deployment's backup job must skip the schema.
  - Without agreed signers, release manifests can only be signed with the development key.
- **Follow-ups:**
  - The exact encodings of the HPKE `info` strings, the envelope header and the manifest fields, in data formats as they are implemented.
  - How `insecure-dev` defines $\mathrm{VK}_k$ and `verify_partial` beyond the signature check, set by its implementation (#39).
  - Further unlock methods: the OS keychain; a WebAuthn PRF output in browsers, which stays **Proposed**.
  - Who signs the manifest.

## Implementation impact

- **Docs and requirements:**
  - Status lines of BA-06, BA-07, BA-08, BA-12, BA-18, BA-22 and BA-24.
  - [Data formats](../protocols/data-formats.md): new §7 (HPKE suite, sealed-secret envelope) and §8 (release manifest), §3 exception paragraph; adds **[DF-08]**–**[DF-12]**.
  - [Eligibility](../protocols/eligibility.md) §1, §2 and §6: adds **[EL-15]** (WebAuthn assertions) and **[EL-16]** (tokens to the organizer).
  - [Key generation](../protocols/key-generation.md) §4, §6, §7 and §8: adds **[KG-19]** (HPKE `info`) and **[KG-20]** (share backups).
  - [Threshold decryption §3](../protocols/threshold-decryption.md#3-tally-attestations): [TD-02]'s **Proposed** exception becomes part of it.
  - [Ballot submission §2.2](../protocols/ballot-submission.md#22-what-each-contract-must-check) ([BS-04]), [contracts/Design.md §3](../../contracts/Design.md#3-sac-smart-account-contract), [wasm/Design.md](../../wasm/Design.md) §3, §4, §5, §8 and §11, [db/Design.md](../../db/Design.md) §4.3, §4.10 and §5, [src/Design.md §8](../../src/Design.md#8-keys-and-secrets), [security model §5.1](../security-model.md#51-post-quantum-status-of-published-data), [overview §12.1](../overview.md#121-abbreviations).
- **Built code affected:** none.
- **Migration:** none; these are the first versions of each format.
- **Criticality:** security-critical, except the backup configuration. Conformance tests first for EL-15, EL-16, KG-19, KG-20 and DF-08–DF-12.
- **Order:**
  - WebAuthn: #22 (M1-3) and #30 (M2-6); passkeys in #64 (M8-7).
  - HPKE and `insecure-dev`: #39 (M4-1), with *q* = 1 in #36 (M3-4) and #26 (M2-2).
  - Core's share schema: #34 (M3-2) and #40 (M4-2).
  - Envelope: #39 (M4-1), #43 (M5-1) and #63 (M8-6).
  - Release manifest: #44 and #45 (M5), #49 (M6-3), #65 (M9-1).
  - Token encryption: #59 (M8-2).

## Related

- [BA-03](Base_Architecture.md#ba-03-paper-properties-and-notation), [BA-06](Base_Architecture.md#ba-06-threshold-key-backend), [BA-07](Base_Architecture.md#ba-07-core-api-key-share), [BA-08](Base_Architecture.md#ba-08-native-key-holder-agent), [BA-12](Base_Architecture.md#ba-12-signature-schemes), [BA-18](Base_Architecture.md#ba-18-registration-and-eligibility), [BA-22](Base_Architecture.md#ba-22-tally-attestations), [BA-24](Base_Architecture.md#ba-24-signed-release-manifest), [ADR-0065](0065-canonical-encodings.md)
- [Data formats](../protocols/data-formats.md), [key generation](../protocols/key-generation.md), [eligibility](../protocols/eligibility.md), [security model T20, T30, T33](../security-model.md#4-threats-and-mitigations)
- Planning issues #22, #26, #30, #34, #36, #39, #40, #43, #44, #45, #49, #59, #63, #64, #65
