# Client Obligations

> **Status:** 📐 Designed · **Scope:** what Core requires of every client that uses it: the Interface, third-party web or mobile clients, and other tools · **Last updated:** 2026-10-12
>
> Decisions: [BA-02 P5](../adr/Base_Architecture.md#ba-02-design-principles) (clients follow Core), [BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets) (hosting), [BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle) (mapping retention, register early), [BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest) (release manifest), [BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability) (this document, bundlers, receipts, portability), [BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations) (privacy guidance). Terms: [overview §12](../overview.md#12-notation-and-glossary). MUST/SHOULD/MAY per [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

Core defines its APIs, formats and protocols, and clients follow them ([P5](../overview.md#10-design-principles)). Some of Rayshomar's guarantees depend on clients doing their part. This document lists those obligations in one place. Core cannot enforce them on a client it does not control. A client that ignores them loses the guarantees that depend on them, and its users should be told.

Key-holder agents and verifier tools are covered by their own protocols ([key generation](key-generation.md), [threshold decryption](threshold-decryption.md)); §7 lists the points that also apply to third-party implementations of them.

---

## 1. Hosting and loading modules
- A web client MUST serve either COOP/COEP headers (cross-origin isolation) or the TFHE-rs `coordinator.js` at its web root, so proof generation can use several threads ([BA-09](../adr/Base_Architecture.md#ba-09-proof-setting-and-performance-targets), [wasm/Design.md §6](../../wasm/Design.md#6-module-encryption)).
- A web client MUST load the WASM modules with Subresource Integrity, using the digests pinned on the election's BBSC.
- A client SHOULD refuse an election whose pinned digests are not in a signed release manifest it trusts ([BA-24](../adr/Base_Architecture.md#ba-24-signed-release-manifest)).

## 2. Ballot validation
- A client MUST encode and validate choices with the shared `protocol` crate's `validate` and `encode`, through the encryption module or the CLI ([ballot types §1](ballot-types.md#1-the-ballot-type-framework)).
- Sanitization silently zeroes an invalid ballot, and nobody tells the voter ([BA-04](../adr/Base_Architecture.md#ba-04-homomorphic-sanitization)). A client that validates differently can therefore lose its voters' votes without anyone noticing.

## 3. Registration and the identity mapping
- Clients SHOULD register participants at invitation time, remind them before the freeze, and show them their registration status ([BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle)).
- A client MUST NOT keep credentials or proofs of possession after it has passed them to Core-API.
- A client that knows which person holds which credential MUST erase that link no later than the election's `mapping_retention_days` after `Finished`. Its backups count too ([BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability)).
- In `token_only` elections, the organizer distributes the registration tokens through its own channel ([BA-18](../adr/Base_Architecture.md#ba-18-registration-and-eligibility)).
- Clients MAY create a new passkey per election, so that a voter's participation is not linkable across elections ([BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations)).
- A synced passkey works only on the domain that created it, and a credential cannot be replaced after Starting. A client that registers passkeys SHOULD tell voters that they can then vote only through it, and that a CLI key or a wallet, registered with a registration token, keeps other clients open to them ([BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability)).

## 4. Submission paths
- A client SHOULD offer at least two independent bundlers, so a voter is not limited to one relay ([BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability), [security model T9](../security-model.md#4-threats-and-mitigations)).
- A client SHOULD tell voters that they can switch to self-pay by re-registering with a wallet address before the freeze.
- A client SHOULD let voters set their own RPC endpoint for the inclusion check, and their own bundler where the paymaster's sponsorship allows it ([BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability)).
- For self-pay, a client SHOULD recommend a fresh wallet address, and say that funding it can still link it to the voter ([BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations)).
- A client SHOULD encourage voters to vote well before the end time. Under `single`, a ballot still pending or rejected after the end cannot be retried ([BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations)).

## 5. Receipts and inclusion
- A client that submits through Core-API's bundler endpoint MUST keep the signed submission receipt and include it in the voter's receipt. If the endpoint gives none, the client SHOULD submit through another bundler ([BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability)).
- After submission, a client MUST keep the `payload_hash` until it has confirmed inclusion ([ballot submission §1](ballot-submission.md#1-the-ballot-payload)).
- A client MUST show the voter a **receipt**: the payload hash and the transaction hash, in a form the voter can copy and look up with a block explorer or tool of their choice, for example `rayshomar-cli check-ballot` ([ballot submission §5](ballot-submission.md#5-verification-and-inclusion)).
- A web client SHOULD say that its own inclusion check reads the chain through the RPC endpoint the page uses, so an independent lookup is the stronger check (security model T21).

## 6. Privacy and voter guidance
- A client SHOULD NOT log participants' IP addresses next to credentials or ballot activity, and SHOULD keep request logs briefly ([BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations)).
- In weighted elections the published leaf list reveals each credential's weight. The Interface MAY round weights into buckets before sending them to Core-API ([BA-27](../adr/Base_Architecture.md#ba-27-accepted-v1-limitations), [ballot types §1.3](ballot-types.md#13-weighting)).
- A client SHOULD tell voters that re-votes are publicly visible per credential, and that re-voting protects only weakly against coercion ([BA-20](../adr/Base_Architecture.md#ba-20-re-voting-statuses-and-ballot-cap)).
- A client SHOULD show the label of an election on a permissioned chain: such an election gives no privacy or integrity guarantee against the chain operator ([BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)).

## 7. Third-party key-holder agents and verifier tools
- They MUST read the chain through an RPC endpoint their operator chooses ([BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)).
- They MUST be able to submit through a bundler or RPC endpoint their operator chooses, with fallbacks, and MUST NOT depend only on Core-API's bundler endpoint ([BA-10](../adr/Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)).
- Verifier tools SHOULD pin the off-chain objects they fetch ([BA-11](../adr/Base_Architecture.md#ba-11-data-storage-and-availability)).

## 8. Conformance
- Core publishes an open **conformance suite** for clients: encoding and validation vectors, Subresource Integrity and release-manifest checks, and the receipt format. A client SHOULD run it and publish its results. Core does not certify or gatekeep clients ([BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability)).
- **Proposed:** an election MAY list allowed client origins in its parameters. The SAC then accepts WebAuthn signatures only from those origins; raw-key and wallet credentials are not affected. The authorities approve the list with the other parameters ([BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability), [BA-21](../adr/Base_Architecture.md#ba-21-approval-of-the-election-parameters)).

## 9. Open questions
- ❓ Where the conformance suite lives and what it covers first ([BA-26](../adr/Base_Architecture.md#ba-26-client-obligations-and-portability)).
- ❓ How Core-API reports the effective mapping retention (`mapping_retention_days` + backup retention) to the Interface ([BA-19](../adr/Base_Architecture.md#ba-19-credential-life-cycle)).
