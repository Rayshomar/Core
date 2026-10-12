# ADR-0027: IPFS for off-chain data, uploaded by clients

- **Status:** Accepted · Refined by [ADR-0042](0042-ballots-stay-on-chain.md), [ADR-0057](0057-verifiers-pin-and-attempt-archive.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0009](0009-configurable-ballot-data-storage.md)

## Context

The `offchain` storage strategy needs a data-availability layer and a decision on who uploads. EIP-4844 blobs expire after about 18 days, which conflicts with permanent verifiability (P6). Uploads proxied by Core would let Core silently drop ballots.

## Decision

- The off-chain layer is **IPFS** (content-addressed). Data stays available as long as it is pinned, and Core, the Interface and any auditor can pin it.
- **Clients upload their own data**: voters their ballots, authorities their DKG messages and partials. They then reference it on chain by `keccak256` hash and IPFS URI. Core pins everything referenced by its elections.

## Consequences

- **Positive:** Core cannot censor off-chain ballots; data is verifiable by hash; no expiry.
- **Negative:**
  - Availability depends on pinning; Core must pin reliably.
  - Clients need an IPFS upload endpoint (a pinning service or gateway).
- **Follow-ups:** which pinning services; whether the EvK uses the same layer (default: yes).

## Related

- [data-formats.md §4](../protocols/data-formats.md#4-large-data-and-blob-references)
