# ADR-0061: Authorities approve the election parameters in DKG round 0

- **Status:** Accepted
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0034](0034-authorities-approve-verifiers.md) (round 0 approves more than the verifier set)

## Context

In the [foundations paper](../foundations.md#election-initialization) the authorities set the election parameters $\mathcal{P}$. In the design, the Interface sets them and Core-API deploys them. In DKG round 0, each authority's agent shows and signs only the party list, the verifier set, *q* and `min_counted` ([ADR-0034](0034-authorities-approve-verifiers.md)). The authorities never see the candidates, the ballot type and its parameters, the voting window, the re-voting policy, the ballot cap or the deadlines, yet their key shares secure exactly that election ([paper-alignment review D4](../reviews/2026-10-12-paper-alignment-review.md#d4-authorities-do-not-approve-the-election-parameters)).

Options considered:
- the agent shows $\mathcal{P}$ and round 0 signs its hash;
- no change: taking part counts as acceptance.

## Decision

- Before round 0, the key-holder agent reads the BBSC configuration through its own RPC endpoint and shows $\mathcal{P}$ to the authority in readable form:
  - the ballot type and its parameters, decoded and checked against `params_hash`;
  - the voting window, the re-voting policy, the ballot cap, `report_invalid`, the tally width, the deadline durations and the permissioned-chain label;
  - as before, the party list, the verifier set, *q* and `min_counted`.
- The round-0 message signs `config_hash`, the hash of the whole BBSC configuration ([data formats §3](../protocols/data-formats.md#3-hashing-and-domain-separation)). An authority that does not approve does not join, and the DKG aborts ([ADR-0038](0038-dkg-abort-ends-attempt.md)).
- The BBSC exposes `configHash()`. Its configuration is set once by `initialize` and has no setter, so what round 0 signs cannot change afterwards.
- The eligibility list is **not** part of what the authorities approve, so [ADR-0020](0020-eligibility-root-publish-only.md) is unchanged.

## Consequences

- **Positive:**
  - The authorities share responsibility for the terms of the election they protect, as in the paper.
  - A misconfigured or manipulated election is caught before any key exists.
  - The signed approvals are on-chain evidence of who accepted which terms (S14).
- **Negative:**
  - More for each authority to review.
  - One authority can veto an attempt over its parameters, as it already can over the verifier set.
- **Follow-ups:**
  - the canonical encoding behind `config_hash` (**Proposed:** `abi.encode` of the configuration struct);
  - how the agent displays large ballot parameters.

## Related

- [key generation §4](../protocols/key-generation.md#4-message-transport), [wasm/Design.md §5](../../wasm/Design.md#5-module-dkg), [contracts/Design.md §2](../../contracts/Design.md#2-bbsc-bulletin-board-smart-contract)
