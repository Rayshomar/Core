# Architecture Decision Records

Decisions are recorded in two places ([BA-01](Base_Architecture.md#ba-01-decision-records-and-documentation)):

- **[Base_Architecture.md](Base_Architecture.md)**: the decisions of the design phase, compacted on 2026-10-13 into sections **BA-01 to BA-27**, one per topic, each holding its final decision. Former ADRs 0001–0063 map to these sections ([table](Base_Architecture.md#former-adr-numbers)).
- **ADR files** `NNNN-short-title.md`: every decision taken after that, one per file, numbered from **0064**. Template: [0000-template.md](0000-template.md).

Each behavior in the docs cites the BA section or the ADR that decided it.

## How ADRs are used here

- **Life cycle:** `Proposed → Accepted`, or `Rejected` (kept, to record why not). An accepted ADR or base section can later become `Deprecated` or `Superseded by` a newer ADR.
- **Accepted ADRs and base sections are not rewritten.** Only their status line changes. A change of mind is a **new** ADR.
- Status-line links, on the BA section or ADR being changed:
  - **Amended by**: a later ADR *changes* part of this decision;
  - **Refined by**: a later ADR *settles an open follow-up* of this decision without changing it;
  - **Superseded by**: a later ADR *replaces* this decision entirely.

  The new ADR names what it changes on its own *Amends*, *Refines* or *Supersedes* line.
- **Workflow:**
  1. Open an issue.
  2. Copy the template with the next number, status `Proposed`.
  3. Open a merge request with the ADR and the doc changes it implies, including the status line of every BA section or ADR it changes. Fill in the ADR's *Implementation impact* section, and set the markers of built parts it invalidates to `📐 since ADR-NNNN` ([BA-01](Base_Architecture.md#ba-01-decision-records-and-documentation) point 4).
  4. Discuss in the MR.
  5. The decider sets `Accepted` (with the date) or `Rejected`, and the MR is merged.
  6. The planner turns the *Implementation impact* section into issues. Implementation MRs cite the BA section or ADR number and the requirement IDs they implement.
- The design docs describe the *current* design; the base architecture and the ADRs record *why*.

## Index

Base architecture: see its [index](Base_Architecture.md#index).

Later ADRs:

| ADR | Title | Status |
|---|---|---|
| [0064](0064-development-conventions-and-toolchain.md) | Adopt the development conventions and the contract toolchain | Accepted |
| [0065](0065-canonical-encodings.md) | Define the canonical encodings of the configuration, ballot parameters, replacements and registration statistics | Accepted |
| [0066](0066-cryptographic-building-blocks.md) | Specify the cryptographic building blocks | Accepted |
| [0067](0067-bulletin-board-and-life-cycle.md) | Settle the no-chain board, the remaining failure outcomes and how verifiers attest | Accepted |
| [0068](0068-v1-scope-archive-and-retention.md) | Defer seven Proposed features after v1, archive attempts as CAR files and bound retention | Accepted |
| [0069](0069-typed-abi-encoding-of-tagged-hashes.md) | Encode every domain-tagged hash as typed `abi.encode` | Accepted |
| [0070](0070-external-id-format-and-untagged-no-chain-signature-hash.md) | Restrict external IDs to printable ASCII and keep the no-chain ballot signature hash untagged | Accepted |
| [0071](0071-canonical-tally-computation.md) | Compute the cipher tally in one canonical way on listed platforms | Accepted |
| [0072](0072-spk-fingerprint-and-webauthn-signature-rules.md) | Adopt the SPK fingerprint format and bound WebAuthn indices and signature bytes | Accepted |
| [0073](0073-conformance-tests-on-the-issue-branch-and-reviews-in-the-issue-mr.md) | Commit conformance tests to the issue branch and keep each issue's review and fixes in its merge request | Accepted |
| [0074](0074-select-entrypoint-v08-provisionally.md) | Select EntryPoint v0.8 provisionally for the first public L2 targets | Proposed |
| [0075](0075-fix-finishing-wire-formats-and-empty-tally.md) | Define the Finishing wire formats and empty tally | Accepted |
