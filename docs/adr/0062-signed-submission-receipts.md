# ADR-0062: Core-API signs a receipt for every ballot its bundler endpoint takes

- **Status:** Accepted
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0055](0055-client-obligations-and-mapping-retention.md) (a new client obligation)

## Context

The [foundations paper](../foundations.md#properties)'s *Accountability* asks that misbehavior be answerable with sufficient evidence. In the counting path, every action of Core-API is a signed on-chain transaction. Relaying is the exception. If Core-API's bundler endpoint accepts an aided ballot and never forwards it, the voter sees that the ballot is missing on chain but cannot show that Core-API received it ([paper-alignment review D5](../reviews/2026-10-12-paper-alignment-review.md#d5-censorship-by-the-relay-leaves-no-evidence), [security model T9](../security-model.md#4-threats-and-mitigations)).

Options considered: a signed submission receipt; no change.

## Decision

- For every UserOp that Core-API's bundler endpoint accepts after pre-verification, it returns a **submission receipt**: the UserOp hash, the BBSC address and the time of receipt.
- The receipt is signed with the attempt's operator key over `keccak256("rayshomar/receipt/v1" ‖ user_op_hash ‖ bbsc_address ‖ received_at)`. Anyone can therefore check it against the operator address on the BBSC.
- **Proposed:** a refusal after pre-verification is signed the same way, with the reason. With the ballot, anyone can then check whether the refusal was justified.
- The client MUST keep the receipt with the payload hash, and MUST include it in the receipt it shows the voter ([client obligations §5](../protocols/client-obligations.md#5-receipts-and-inclusion)).
- A receipt for a ballot that is still missing from the BBSC after the end time is public evidence that the relay dropped it. An endpoint that gives no receipt tells the client at once to use another bundler.
- `rayshomar-cli check-ballot` accepts a receipt and reports either "included" or "missing despite a receipt".

## Consequences

- **Positive:** censorship by Core-API's relay becomes attributable (S14), and the voter learns at once when to switch routes.
- **Negative:**
  - A signature per accepted UserOp.
  - The receipt only covers Core-API's endpoint. Third-party bundlers give no such evidence.
  - Receipts prove receipt, not inclusion. A dropped ballot is still lost, unless the voter can submit again before the end.
- **Follow-ups:** the receipt's wire format, in the bundler endpoint's API.

## Related

- [ballot submission §2](../protocols/ballot-submission.md#2-aided-path-erc-4337) and [§5](../protocols/ballot-submission.md#5-verification-and-inclusion), [data formats §3](../protocols/data-formats.md#3-hashing-and-domain-separation), [ADR-0060](0060-properties-and-limits-from-the-paper.md)
