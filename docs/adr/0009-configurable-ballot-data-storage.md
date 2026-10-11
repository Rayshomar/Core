# ADR-0009: Configurable ballot-data storage

- **Status:** Accepted · Refined by [ADR-0027](0027-ipfs-client-uploads.md), [ADR-0042](0042-ballots-stay-on-chain.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

A proven encrypted ballot is several kilobytes and grows with the number of candidates. Storing that much in contract storage is costly on L2s and prohibitive on L1. The options are: calldata/events with a hash in storage; full contract storage; or off-chain data availability (IPFS, Arweave, blob DA) with a hash and pointer.

## Decision

The storage strategy is **configurable per election** and recorded in the BBSC configuration:

| Strategy | Ballot bytes live in | BBSC storage keeps |
|---|---|---|
| `calldata` | Transaction calldata and an emitted event | Hash + status |
| `storage` | Contract storage | Bytes + hash + status |
| `offchain` | A DA layer | Hash + pointer + status |

In every strategy the ballot hash and status are on chain. The same choice applies to other large data (cipher tally, DKG messages, partial decryptions), and the EvK is always off chain.

## Consequences

- **Positive:** each deployment target can use an economically sensible option.
- **Negative:**
  - The indexer, verifier and CLI must support all three strategies.
  - `offchain` adds a dependency on the DA layer's availability.
- **Follow-ups:** gas estimates per strategy for the Starting fee check.

## Related

- [ADR-0008](0008-multi-target-bulletin-board.md), [data-formats.md](../protocols/data-formats.md)
