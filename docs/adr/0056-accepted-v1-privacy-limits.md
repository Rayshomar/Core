# ADR-0056: Accepted v1 privacy limits — public weights, network metadata, self-pay linkability

- **Status:** Accepted
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers

## Context

The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) raised three privacy limits for which the maintainers chose to keep the design, state the limit and give guidance:

- **[PRIV-05](../reviews/2026-10-11-security-ux-review.md#priv-05-public-weights-reveal-holdings):** in weighted elections, each credential's weight is in the published leaf list, so a shareholder vote reveals each credential's holding. Public weights make the weighted tally publicly recomputable, and the tally-width check now needs them ([ADR-0043](0043-everyone-checks-tally-width.md)). Considered: weight buckets; encrypted weights with a proof of correct weighting (research); documentation only.
- **[PRIV-06](../reviews/2026-10-11-security-ux-review.md#priv-06-network-metadata):**
  - Core-API's bundler endpoint sees the participant-scoped API key, the IP address and the ballot's timing together.
  - RPC and bundler providers see IP addresses next to leaves.
  - Voters no longer upload anything to IPFS ([ADR-0042](0042-ballots-stay-on-chain.md)).

  Considered: operator guidance; a relay that strips IP addresses; documentation only.
- **[PRIV-07](../reviews/2026-10-11-security-ux-review.md#priv-07-self-pay-wallets-are-linkable):** a self-pay wallet links the ballot to the wallet's history and funding. Considered: recommending a fresh address; preferring the aided path; documentation only.

## Decision

The design stays as it is for v1. The security model states the three limits, with this guidance:

1. **Public weights.** The Interface may round weights into buckets before sending them to Core, trading precision for privacy. Core needs no change, and the tally-width check still works. Encrypted weights are not adopted, because they would break the public recomputation and the width check.
2. **Network metadata.** Core-API's bundler endpoint does not log client IP addresses, and request logs are kept briefly (**Proposed:** at most 7 days). The client obligations ask the Interface to do the same ([ADR-0055](0055-client-obligations-and-mapping-retention.md)). No IP-stripping relay is added.
3. **Self-pay linkability.** Clients recommend a fresh wallet address for self-pay, and say that funding it can still link it.

## Consequences

- **Positive:** no new components; the limits are visible to organizers, voters and auditors.
- **Negative:** the three risks remain. Network metadata depends on operators following the guidance.

## Related

- [ADR-0047](0047-accepted-v1-limitations.md), [ballot-types.md §1.3](../protocols/ballot-types.md#13-weighting), [client-obligations.md](../protocols/client-obligations.md), [security model §5](../security-model.md#5-limitations-and-non-goals)
