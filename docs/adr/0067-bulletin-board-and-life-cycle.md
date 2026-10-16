# ADR-0067: Settle the no-chain board, the remaining failure outcomes and how verifiers attest

- **Status:** Accepted
- **Date:** 2026-10-16
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [BA-10](Base_Architecture.md#ba-10-deployment-targets-and-chain-trust) points 2 and 3 (party signatures on the no-chain board; the **Proposed** test-election mark is adopted); [BA-16](Base_Architecture.md#ba-16-deadline-schedule) (the **Proposed** failure reasons `verification_timeout` and `invalid_partials` are adopted); [BA-19](Base_Architecture.md#ba-19-credential-life-cycle) point 3 (the **Proposed** handling of a scheduled start is adopted); [BA-22](Base_Architecture.md#ba-22-tally-attestations) point 2 (verifiers attest from their own accounts); [BA-23](Base_Architecture.md#ba-23-partial-decryption-and-attested-results) point 3 (the **Proposed** `invalid_partials` failure is adopted)
- **Roadmap decisions:** D-08, D-12, D-17

## Context

- **No-chain board.** In no-chain mode Core-API signs every board entry, attestations included, so Core alone could fabricate the *q* attestations that open decryption ([BA-10](Base_Architecture.md#ba-10-deployment-targets-and-chain-trust), review SEC-03). [Data formats §6](../protocols/data-formats.md#6-no-chain-board-entries) and [ballot submission §7](../protocols/ballot-submission.md#7-no-chain-mode) covered only ballots; whether authorities sign their board entries was ❓, and the test-election mark and the append-only enforcement in the DB were **Proposed**. Demo 1 runs entirely on this board.
- **Failure outcomes.** [BA-16](Base_Architecture.md#ba-16-deadline-schedule) left two missed deadlines without an adopted outcome: the verification window (a ballot still `pending`) and the result window (*t* or more partials, but no result with *q* attestations because too many partials are invalid). Without them an attempt can hang on chain, against S12 (liveness). [BA-19](Base_Architecture.md#ba-19-credential-life-cycle) point 3 proposed what a scheduled start does when authorities are missing.
- **Verifier attestations.** [BA-22](Base_Architecture.md#ba-22-tally-attestations) point 2 proposed that verifiers attest from their own accounts and left how they submit ❓. Verifiers have no leaf, so the SAC/PSC path does not fit them.

## Decision

1. **No-chain board.**
   1. Authorities sign each DKG message and partial with their SSK over `keccak256` of the board payload, which names their leaf. Verifiers sign their attestations with their account key. Core-API checks the signature and the signer's membership (party list or approved verifier set) before appending, and stores the signature in the entry.
   2. Core-API serves the board log, entries and signatures, so clients verify it themselves.
   3. No-chain elections are marked as test elections in Core-API's API and in the board's configuration entry.
   4. `board_entry` is append-only, enforced by a trigger and by DB grants.
2. **Failure outcomes.**
   - `verification_timeout`: if a ballot is still `pending` when the verification window ends, the attempt may move from `Closed` to `Failed`.
   - `invalid_partials`: if *t* or more partials were posted but no result has *q* attestations when the result window ends, `fail()` is allowed.

   So no attempt can hang on chain after deployment (S12). A **scheduled start** with missing authorities keeps the attempt in Ready and reports them, until they register or the Interface confirms their exclusion.
3. **Verifier attestations.** Verifiers send `attestTally` and `attestResult` as plain transactions from their own accounts (the approved addresses), through an RPC endpoint they choose, and pay their own gas. Nothing sponsors them in v1.

## Consequences

- **Positive:** in no-chain mode Core can no longer forge authority messages, partials or attestations, and anyone given the log can check them; every missed deadline now has an outcome; verifiers need no account abstraction, and the BBSC identifies them by `msg.sender`.
- **Negative:**
  - Core-API still decides what enters the no-chain board and in which order, so the mode stays without public verifiability or privacy against Core ([BA-10](Base_Architecture.md#ba-10-deployment-targets-and-chain-trust)).
  - Verifiers need a funded account on the target chain.
  - A scheduled start can slip indefinitely while authorities are missing.
- **Follow-ups:** the default window lengths (D-29, after the benchmarks); the exact board-entry fields, in the migration of #34 and in data formats.

## Implementation impact

- **Docs and requirements:**
  - Status lines of BA-10, BA-16, BA-19, BA-22 and BA-23.
  - [Data formats §6](../protocols/data-formats.md#6-no-chain-board-entries) and §9: adds **[DF-13]** (party signatures), **[DF-14]** (serving the log) and **[DF-15]** (test-election mark); the open question on authority signatures is closed.
  - [Ballot submission](../protocols/ballot-submission.md) §5 and §7: [BS-19] loses its **Proposed** part; adds **[BS-24]** (`verification_timeout`).
  - [Threshold decryption](../protocols/threshold-decryption.md) §2, §3, §4 and §6: adds **[TD-15]** (attestations by `msg.sender`).
  - [Eligibility §2](../protocols/eligibility.md#2-registration-state-ready): adds **[EL-17]** (scheduled start).
  - [Security model](../security-model.md): [SM-23] is edited in place to allow `invalid_partials` after the result window (owner's decision for this ADR); S12 status; the no-chain limitation in §5.
  - State machine, per CLAUDE.md: [overview §8](../overview.md#8-election-life-cycle) (diagram and §8.1), [contracts/Design.md](../../contracts/Design.md) §2.2–2.4 and §10, [src/Design.md](../../src/Design.md) §4, §5 and §7, [db/Design.md](../../db/Design.md) §4.4 (`failure_reason`) and §4.16; [wasm/Design.md §9](../../wasm/Design.md#9-local-use-rayshomar-cli).
- **Built code affected:** none.
- **Migration:** none.
- **Criticality:** security-critical (board authentication, `fail()` rules, attestation checks); the DB trigger and grants are low-risk.
- **Order:**
  - No-chain board: #34 (M3-2 schema), #35 (M3-3 board), #38 (M3-6 board rules), #45 (M5-3 verifier and audit commands).
  - Failure outcomes: #26 and #28 (M2-2, M2-4), #37 (M3-5 state machine, scheduled start), #38 (M3-6), #42 (M4-4 Finishing), #60 (M8-3 exclusion).
  - Verifier attestations: #28 (M2-4), #55 (M7-6).

## Related

- [BA-10](Base_Architecture.md#ba-10-deployment-targets-and-chain-trust), [BA-15](Base_Architecture.md#ba-15-election-attempts-and-transitions), [BA-16](Base_Architecture.md#ba-16-deadline-schedule), [BA-19](Base_Architecture.md#ba-19-credential-life-cycle), [BA-22](Base_Architecture.md#ba-22-tally-attestations), [BA-23](Base_Architecture.md#ba-23-partial-decryption-and-attested-results)
- [Overview §8](../overview.md#8-election-life-cycle), [data formats §6](../protocols/data-formats.md#6-no-chain-board-entries), [threshold decryption](../protocols/threshold-decryption.md), [security model S12, T26](../security-model.md#3-security-properties)
- Planning issues #26, #28, #34, #35, #37, #38, #42, #45, #55, #60
