# ADR-0035: No-chain mode for development and tests only; key holders choose their RPC

- **Status:** Accepted · Refined by [ADR-0052](0052-chain-operators-and-sequencers.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Amends:** [ADR-0008](0008-multi-target-bulletin-board.md) (no-chain mode is no longer offered for low-stakes elections)

## Context

The decryption step must check that the tally was attested before it decrypts ([ADR-0018](0018-tally-attestations-before-decryption.md)). The [2026-10-11 review, SEC-03](../reviews/2026-10-11-security-ux-review.md#sec-03-the-decryption-window-check-trusts-whoever-supplies-chain-data) found that this check is only as good as the source of chain data:

- on EVM targets, the key holder reads the BBSC through some RPC endpoint, which could lie about the window and the tally;
- in no-chain mode, Core-API signs every board entry, including attestation entries, so Core alone could fabricate *k* attestations and get an individual ballot decrypted.

Options considered: verifier-signed attestations checked inside the decryption step; light-client proofs of BBSC state; restricting no-chain mode and documenting the RPC trust.

## Decision

- **No-chain mode is for development, tests and demonstrations only.** Elections with real voters use an EVM target. A no-chain attempt is labelled as giving neither public verifiability nor privacy against Core.
- **Key holders and verifiers read the chain through an RPC endpoint they choose**: their own node, or a provider independent of Core and the Interface. Core-API's index is a convenience only.
- Verifier-signed attestations checked inside the decryption step are not adopted for now. They are the natural next step if RPC trust proves insufficient.

## Consequences

- **Positive:** no protocol change; the trust behind the attestation gate is explicit.
- **Negative:**
  - A lying RPC provider, for example one colluding with Core, can still show a key holder a fake open window and tally. This residual risk is recorded as T26.
  - No-chain mode loses its "low-stakes elections" use.
- **Follow-ups:** **Proposed:** Core-API marks no-chain elections as test elections in its API and in the board's configuration entry.

## Related

- [ADR-0032](0032-native-key-holder-agent.md), [data-formats.md §6](../protocols/data-formats.md#6-no-chain-board-entries), [security model §5](../security-model.md#5-limitations-and-non-goals)
