# ADR-0042: Ballots stay on chain; IPFS only for large public objects

- **Status:** Accepted · Refined by [ADR-0057](0057-verifiers-pin-and-attempt-archive.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0009](0009-configurable-ballot-data-storage.md), [ADR-0027](0027-ipfs-client-uploads.md)

## Context

With the `offchain` strategy, a ballot was a hash and an IPFS URI on chain, and the voter uploaded the bytes ([ADR-0027](0027-ipfs-client-uploads.md)). The [2026-10-11 review, SEC-10](../reviews/2026-10-11-security-ux-review.md#sec-10-off-chain-ballots-make-validity-depend-on-availability) found that this makes a ballot's validity depend on whether its bytes can be fetched:

- a self-pay voter can withhold the bytes, or publish them only after Core has given up;
- Core and each verifier may then see different availability, so they derive different counted lists;
- since [ADR-0033](0033-attestations-re-verify-every-ballot.md) every verifier must fetch every ballot, so such a disagreement blocks the attestations and fails the attempt.

Availability is not something everyone can check the same way, but the counted set must be identical for everyone. Data in transaction calldata, by contrast, is available to anyone with chain access.

Options considered: ballots always on chain; an availability rule that turns unfetchable ballots into final rejections; Core uploading the ballots it relays.

## Decision

- **Ballot bytes are always on chain**: in transaction calldata (with an event) or in contract storage. The election's `storage_strategy` may still be `offchain`; ballots then use `calldata`.
- **IPFS is kept for large public objects**: EvK, CRS, DKG messages, the eligibility leaf list, the registration statistics, the cipher tally and partial decryptions.
- **Availability is checked before a step uses an off-chain object.**
  - A DKG message that cannot be fetched counts as missing for its round.
  - Keys that cannot be fetched block `unlock()`.
  - A tally or partial that cannot be fetched is not attested by verifiers.
- Core still pins every referenced IPFS object ([ADR-0027](0027-ipfs-client-uploads.md)). Voters no longer upload anything to IPFS.

## Consequences

- **Positive:**
  - Every party sees the same ballots, so validity is objective again.
  - Voters need no IPFS upload endpoint.
  - Ballots stay verifiable as long as the chain's history is available (P6).
- **Negative:**
  - On Ethereum L1, ballots in calldata are expensive; L1 elections cost more per ballot. EIP-4844 blobs are not an alternative, because they expire.
  - Large ballots (many candidates or ranks) increase gas on every target; ballot-size limits (review UX-04) must account for it.

## Related

- [data-formats.md §4](../protocols/data-formats.md#4-large-data-and-blob-references), [ballot-submission.md §2.1](../protocols/ballot-submission.md#21-userop-contents)
