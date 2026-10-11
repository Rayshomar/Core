# Architecture Decision Records

Each file records one decision: its context, the decision and its consequences. Format and rules: [ADR-0001](0001-record-architecture-decisions.md); template: [0000-template.md](0000-template.md).

## How ADRs are used here

- **Life cycle:** `Proposed → Accepted`, or `Rejected` (kept, to record why not). An accepted ADR can later become `Deprecated` or `Superseded by` a newer one.
- **Accepted ADRs are not rewritten.** Only their status line changes. A change of mind is a **new** ADR.
- Status-line links between ADRs:
  - **Amended by**: a later ADR *changes* part of this decision;
  - **Refined by**: a later ADR *settles an open follow-up* of this decision without changing it;
  - **Superseded by**: a later ADR *replaces* this decision entirely.
- **Workflow:**
  1. Open an issue.
  2. Copy the template with the next number, status `Proposed`.
  3. Open a merge request with the ADR and the doc changes it implies.
  4. Discuss in the MR.
  5. The decider sets `Accepted` (with the date) or `Rejected`, and the MR is merged.
  6. Implementation MRs cite the ADR number.
- The design docs describe the *current* design; ADRs are the history of *why*.

## Index

| ADR | Title | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-documentation-structure.md) | Documentation structure | Accepted |
| [0003](0003-core-design-principles.md) | Core design principles (P1–P6) | Accepted |
| [0004](0004-homomorphic-ballot-sanitization.md) | Enforce ballot rules by homomorphic sanitization | Accepted · refined by 0024 |
| [0005](0005-pluggable-threshold-key-protocol.md) | Pluggable threshold key generation and decryption, protocol TBD | Accepted · refined by 0016, 0017 |
| [0006](0006-core-api-holds-one-key-share.md) | Core-API holds one key share | Accepted · refined by 0028 |
| [0007](0007-extensible-ballot-type-registry.md) | Extensible ballot-type registry | Accepted · refined by 0025 |
| [0008](0008-multi-target-bulletin-board.md) | One bulletin-board abstraction for EVM chains and no-chain mode | Accepted · refined by 0026 |
| [0009](0009-configurable-ballot-data-storage.md) | Configurable ballot-data storage | Accepted · refined by 0027 |
| [0010](0010-signature-schemes-p256-and-secp256k1.md) | Signature schemes — P-256 first, secp256k1 supported | Accepted |
| [0011](0011-configurable-deployer-scope.md) | Configurable deployer (DSC) scope | Accepted · refined by 0023 |
| [0012](0012-configurable-revoting-policy.md) | Configurable re-voting policy | Accepted · refined by 0024 |
| [0013](0013-election-attempts-and-terminal-states.md) | Election attempts, Cancelled and Failed states | Accepted · amended by 0022, refined by 0021 |
| [0014](0014-interface-driven-governance.md) | Interface-driven governance of transitions | Accepted · amended by 0018, refined by 0022 |
| [0015](0015-native-cli-for-direct-participation.md) | Native CLI for direct participation and verification | Accepted · refined by 0029, 0030 |
| [0016](0016-develop-on-insecure-dev-backend.md) | Develop on the insecure-dev key backend; choose the production backend later | Accepted |
| [0017](0017-key-holders-run-in-browser.md) | Key holders run DKG and decryption in the browser | Accepted |
| [0018](0018-tally-attestations-before-decryption.md) | Tally attestations before threshold decryption | Accepted |
| [0019](0019-passphrase-encrypted-share-backups.md) | Passphrase-encrypted DSK share backups | Accepted |
| [0020](0020-eligibility-root-publish-only.md) | Eligibility root is verified by publication only | Accepted |
| [0021](0021-credential-lifecycle.md) | Credential life cycle — carry-over, loss and retention | Accepted |
| [0022](0022-transition-permissions.md) | Who may close, fail and cancel | Accepted |
| [0023](0023-dsc-safe-module-budgeted-operator.md) | DSC as a Safe module with a budgeted operator | Accepted |
| [0024](0024-ballot-rejection-and-invalid-count.md) | Rejected ballots never cost the vote; invalid count is configurable | Accepted |
| [0025](0025-v1-ballot-feature-scope.md) | v1 scope — no elimination methods; Benaloh challenge later | Accepted |
| [0026](0026-erc4337-infrastructure.md) | ERC-4337 infrastructure — authorities via SAC, NaaS bundlers first, one PSC per DSC | Accepted |
| [0027](0027-ipfs-client-uploads.md) | IPFS for off-chain data, uploaded by clients | Accepted |
| [0028](0028-pluggable-secret-backends.md) | Pluggable secret backends for Core keys | Accepted |
| [0029](0029-repository-layout.md) | Repository layout — keep part directories | Accepted |
| [0030](0030-cli-registration-tokens.md) | One-time registration tokens for direct registration | Accepted |
| [0031](0031-zk-compute-load-verify.md) | ZK proofs optimized for voter devices | Accepted |
