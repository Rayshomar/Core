# ADR-0013: Election attempts, Cancelled and Failed states

- **Status:** Accepted · Amended by [ADR-0022](0022-transition-permissions.md), [ADR-0038](0038-dkg-abort-ends-attempt.md) · Refined by [ADR-0021](0021-credential-lifecycle.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

The original life cycle had six states (Ready, Starting, InProgress, Stopped, Finishing, Finished). A cancelled election was to return to Ready after deleting its ballots and keys. But on-chain data cannot be deleted, and some failures, such as too few key holders at decryption, cannot be recovered.

## Decision

- An **election** can have several **attempts**. Each attempt has its own BBSC, keys and ballots.
- Two terminal states are added per attempt:
  - **Cancelled**: requested in Ready or InProgress;
  - **Failed**: e.g. fewer than *t* valid partial decryptions before the deadline.
- Re-running an election opens a **new attempt** in Ready with a fresh BBSC.
- Retryable problems while Starting (insufficient funds after a timeout, aborted DKG) return the same attempt to Ready.
- The BBSC mirrors the attempt's phase on chain.

## Consequences

- **Positive:** on-chain history stays honest and complete; failures are explicit.
- **Negative:** the DB needs separate election and attempt records.
- **Follow-ups (❓):**
  - Do credential registrations carry over to a new attempt?
  - May Stopped or Finishing attempts be cancelled?

## Related

- [Overview §8](../overview.md#8-election-life-cycle), [db/Design.md](../../db/Design.md)
