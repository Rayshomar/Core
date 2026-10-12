# ADR-0026: ERC-4337 infrastructure — authorities via SAC, NaaS bundlers first, one PSC per DSC

- **Status:** Accepted · Refined by [ADR-0032](0032-native-key-holder-agent.md), [ADR-0049](0049-party-bound-calls-write-once-statuses.md), [ADR-0051](0051-paymaster-checks-bbsc-state.md), [ADR-0055](0055-client-obligations-and-mapping-retention.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0008](0008-multi-target-bulletin-board.md)

## Context

Open points:
- how authorities put DKG messages and partials on chain;
- whether Core runs its own bundler;
- how the PSC is scoped and how voters are spread over SACs.

## Decision

- **Authorities use the shared SAC/PSC path** with `role = authority`, sponsored by the DSC and signed with their SPK. Large payloads use the off-chain storage strategy so UserOps stay small.
- **Core-API forwards UserOps to NaaS bundlers for now** after pre-verifying ballots. Running its own bundler comes later. Voters may always use any other bundler.
- **One staked PSC per DSC**, tracking per-election budgets internally. **Voters are spread over SACs** of a batch size set by benchmarks.

## Consequences

- **Positive:** no wallets for authorities; less infrastructure to start with; one stake per DSC.
- **Negative:**
  - **Permissioned chains have no public bundlers**, so until Core runs its own, the operator of a permissioned chain must provide one ([ADR-0008](0008-multi-target-bulletin-board.md)).
  - The SAC's validation must allow authority functions in addition to `submitBallot`.
- **Follow-ups:** own bundler; SAC batch size; Solidity and EntryPoint versions.

## Related

- [contracts/Design.md](../../contracts/Design.md), [src/Design.md](../../src/Design.md)
