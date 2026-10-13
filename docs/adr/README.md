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
| [0002](0002-documentation-structure.md) | Documentation structure | Accepted · refined by 0059 |
| [0003](0003-core-design-principles.md) | Core design principles (P1–P6) | Accepted · refined by 0044, 0055 |
| [0004](0004-homomorphic-ballot-sanitization.md) | Enforce ballot rules by homomorphic sanitization | Accepted · refined by 0024 |
| [0005](0005-pluggable-threshold-key-protocol.md) | Pluggable threshold key generation and decryption, protocol TBD | Accepted · refined by 0016, 0017 |
| [0006](0006-core-api-holds-one-key-share.md) | Core-API holds one key share | Accepted · refined by 0028 |
| [0007](0007-extensible-ballot-type-registry.md) | Extensible ballot-type registry | Accepted · refined by 0025 |
| [0008](0008-multi-target-bulletin-board.md) | One bulletin-board abstraction for EVM chains and no-chain mode | Accepted · refined by 0026, amended by 0035, 0052 |
| [0009](0009-configurable-ballot-data-storage.md) | Configurable ballot-data storage | Accepted · refined by 0027, 0042 |
| [0010](0010-signature-schemes-p256-and-secp256k1.md) | Signature schemes — P-256 first, secp256k1 supported | Accepted · refined by 0063 |
| [0011](0011-configurable-deployer-scope.md) | Configurable deployer (DSC) scope | Accepted · refined by 0023 |
| [0012](0012-configurable-revoting-policy.md) | Configurable re-voting policy | Accepted · refined by 0024, 0040, 0046, 0049 |
| [0013](0013-election-attempts-and-terminal-states.md) | Election attempts, Cancelled and Failed states | Accepted · amended by 0022, 0038, refined by 0021 |
| [0014](0014-interface-driven-governance.md) | Interface-driven governance of transitions | Accepted · amended by 0018, 0037, refined by 0022 |
| [0015](0015-native-cli-for-direct-participation.md) | Native CLI for direct participation and verification | Accepted · refined by 0029, 0030 |
| [0016](0016-develop-on-insecure-dev-backend.md) | Develop on the insecure-dev key backend; choose the production backend later | Accepted · refined by 0044 |
| [0017](0017-key-holders-run-in-browser.md) | Key holders run DKG and decryption in the browser | Superseded by 0032 |
| [0018](0018-tally-attestations-before-decryption.md) | Tally attestations before threshold decryption | Accepted · refined by 0053, amended by 0033, 0034 |
| [0019](0019-passphrase-encrypted-share-backups.md) | Passphrase-encrypted DSK share backups | Accepted |
| [0020](0020-eligibility-root-publish-only.md) | Eligibility root is verified by publication only | Accepted · refined by 0036 |
| [0021](0021-credential-lifecycle.md) | Credential life cycle — carry-over, loss and retention | Accepted · refined by 0039, 0050, 0055 |
| [0022](0022-transition-permissions.md) | Who may close, fail and cancel | Accepted · refined by 0037, 0038 |
| [0023](0023-dsc-safe-module-budgeted-operator.md) | DSC as a Safe module with a budgeted operator | Accepted · refined by 0054 |
| [0024](0024-ballot-rejection-and-invalid-count.md) | Rejected ballots never cost the vote; invalid count is configurable | Accepted · amended by 0040 |
| [0025](0025-v1-ballot-feature-scope.md) | v1 scope — no elimination methods; Benaloh challenge later | Accepted · refined by 0058 |
| [0026](0026-erc4337-infrastructure.md) | ERC-4337 infrastructure — authorities via SAC, NaaS bundlers first, one PSC per DSC | Accepted · refined by 0032, 0049, 0051, 0055 |
| [0027](0027-ipfs-client-uploads.md) | IPFS for off-chain data, uploaded by clients | Accepted · refined by 0042, 0057 |
| [0028](0028-pluggable-secret-backends.md) | Pluggable secret backends for Core keys | Accepted · refined by 0045 |
| [0029](0029-repository-layout.md) | Repository layout — keep part directories | Accepted |
| [0030](0030-cli-registration-tokens.md) | One-time registration tokens for direct registration | Accepted · refined by 0032, 0036 |
| [0031](0031-zk-compute-load-verify.md) | ZK proofs optimized for voter devices | Accepted · refined by 0048 |
| [0032](0032-native-key-holder-agent.md) | Key holders run a native key-holder agent | Accepted |
| [0033](0033-attestations-re-verify-every-ballot.md) | Tally attestations re-verify every ballot, with a minimum counted set | Accepted |
| [0034](0034-authorities-approve-verifiers.md) | Authorities approve the verifier set; at least two attestations | Accepted · refined by 0061 |
| [0035](0035-no-chain-mode-for-tests-only.md) | No-chain mode for development and tests only; key holders choose their RPC | Accepted · refined by 0052 |
| [0036](0036-registration-integrity.md) | Registration integrity — authenticated replacement, statistics, token-only elections | Accepted · refined by 0050 |
| [0037](0037-core-partial-first-attested-results.md) | Core posts its partial first; results are posted with verifier attestations | Accepted · refined by 0049, 0052, 0053 |
| [0038](0038-dkg-abort-ends-attempt.md) | A DKG abort ends the attempt | Accepted |
| [0039](0039-authority-exclusion-needs-confirmation.md) | Authorities missing at Starting are excluded only with confirmation | Accepted |
| [0040](0040-per-credential-ballot-cap.md) | Per-credential ballot cap, newest-first verification and a Stopped deadline | Accepted · refined by 0053, amended by 0049, 0051 |
| [0041](0041-registration-stays-before-starting.md) | Registration stays before Starting; clients prompt early | Accepted · refined by 0054 |
| [0042](0042-ballots-stay-on-chain.md) | Ballots stay on chain; IPFS only for large public objects | Accepted · refined by 0057 |
| [0043](0043-everyone-checks-tally-width.md) | Verifiers and key holders recompute the minimum tally width | Accepted |
| [0044](0044-signed-release-manifest.md) | A signed release manifest anchors official code | Accepted |
| [0045](0045-key-material-excluded-from-backups.md) | Core's key share is excluded from backups; no everlasting privacy | Accepted · refined by 0055 |
| [0046](0046-revoting-coercion-limits.md) | Re-voting resists coercion only weakly; research stronger protection | Accepted |
| [0047](0047-accepted-v1-limitations.md) | Accepted v1 limitations — cross-election linkability, late rejections, DKG dropouts | Accepted |
| [0048](0048-performance-targets-before-v1.md) | Performance targets for voter devices and verifiers, set by benchmarks before v1 | Accepted · refined by 0053 |
| [0049](0049-party-bound-calls-write-once-statuses.md) | Authority calls name their party; ballot statuses are write-once | Accepted |
| [0050](0050-registration-bound-to-attempt.md) | Registration messages are bound to the attempt | Accepted |
| [0051](0051-paymaster-checks-bbsc-state.md) | The paymaster checks BBSC state; separate allowances for voters and authorities | Accepted |
| [0052](0052-chain-operators-and-sequencers.md) | Chain operators and sequencers — permissioned chains are labelled, key holders submit independently, deadlines exceed the forced-inclusion delay | Accepted |
| [0053](0053-deadline-schedule.md) | Deadlines form one schedule; their values are set by benchmarks | Accepted |
| [0054](0054-readiness-report-and-organizer-guide.md) | Core-API reports election readiness; organizers get a pre-flight guide | Accepted |
| [0055](0055-client-obligations-and-mapping-retention.md) | Core publishes client obligations; the identity mapping's retention includes backups | Accepted · refined by 0062, 0063 |
| [0056](0056-accepted-v1-privacy-limits.md) | Accepted v1 privacy limits — public weights, network metadata, self-pay linkability | Accepted |
| [0057](0057-verifiers-pin-and-attempt-archive.md) | Verifiers pin the public objects they check; Core-API archives each attempt | Accepted |
| [0058](0058-seeded-encryption-for-benaloh.md) | Seeded encryption is available for the later Benaloh challenge | Accepted |
| [0059](0059-foundations-paper-properties-and-notation.md) | The foundations paper, its property names and its notation | Accepted · refined by 0060 |
| [0060](0060-properties-and-limits-from-the-paper.md) | Properties and limits from the foundations paper | Accepted |
| [0061](0061-authorities-approve-the-election-parameters.md) | Authorities approve the election parameters in DKG round 0 | Accepted |
| [0062](0062-signed-submission-receipts.md) | Core-API signs a receipt for every ballot its bundler endpoint takes | Accepted |
| [0063](0063-client-portability-and-conformance.md) | Client portability and conformance — passkey binding, voters' own endpoints, a conformance suite, optional allowed origins | Accepted |
