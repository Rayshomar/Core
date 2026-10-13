# ADR-0055: Core publishes client obligations; the identity mapping's retention includes backups

- **Status:** Accepted · Refined by [ADR-0062](0062-signed-submission-receipts.md), [ADR-0063](0063-client-portability-and-conformance.md)
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0003](0003-core-design-principles.md) (P5: what Core requires of clients is published in one document), [ADR-0021](0021-credential-lifecycle.md) (mapping retention), [ADR-0026](0026-erc4337-infrastructure.md) (bundler alternatives for voters), [ADR-0045](0045-key-material-excluded-from-backups.md) (backups)

## Context

The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) found:

- **[PRIV-04](../reviews/2026-10-11-security-ux-review.md#priv-04-the-interface-keeps-the-identity-mapping):**
  - Registration usually passes through the Interface, which therefore learns which person holds which credential, and through that their ballot timing and re-votes, for as long as it wants.
  - Core's retention period ([ADR-0021](0021-credential-lifecycle.md)) erases only Core's live copy. Core's DB backups keep the mapping, and [ADR-0045](0045-key-material-excluded-from-backups.md) excluded only the key share from them.
- **[UX-07](../reviews/2026-10-11-security-ux-review.md#ux-07-alternatives-to-cores-relay-are-impractical):** the security model told voters to switch to another bundler or self-pay if Core's relay censors them. Public bundlers usually need an account, and self-pay needs a funded wallet on the target chain, chosen at registration. For most voters there is no practical alternative.

Several earlier decisions also left requirements on clients with no single place to find them: hosting headers ([ADR-0048](0048-performance-targets-before-v1.md)), early registration prompts ([ADR-0041](0041-registration-stays-before-starting.md)), and voter guidance on re-voting ([ADR-0046](0046-revoting-coercion-limits.md)) and late rejections ([ADR-0047](0047-accepted-v1-limitations.md)).

Options considered:
- for PRIV-04: client obligations plus a backup limit; token-only registration by default; documentation only;
- for UX-07: an honest threat entry plus a recommendation to clients; a hard requirement on the Interface; documentation only.

## Decision

1. **Client obligations.** Core publishes what every client, the Interface included, must and should do: [docs/protocols/client-obligations.md](../protocols/client-obligations.md). A client that does not follow them loses the guarantees that depend on them. New client requirements are added there.
2. **The Interface's copy of the mapping.** Clients must not keep credentials or proofs of possession after registration. They must erase the link between a person and a credential no later than the election's retention period (`mapping_retention_days`).
3. **Core's backups.**
   - DB backups that contain the mapping are kept for at most a stated backup retention period *B*.
   - An election's mapping is completely erased only once every backup taken before the erasure has expired, so the **effective retention** is `mapping_retention_days` + *B*.
   - Core-API reports the effective retention to the Interface, and the security model states it. **Proposed:** *B* ≤ 30 days.
4. **Bundlers for voters.** The security model states that most voters have no practical alternative to the Interface's relay. Clients should offer at least two independent bundlers. A voter can switch to self-pay by re-registering before the freeze.

## Consequences

- **Positive:**
  - One place states what Core expects of clients.
  - The mapping's real lifetime, backups included, is stated.
  - The security model no longer overstates the alternatives to the relay.
- **Negative:**
  - Core cannot enforce the obligations on the proprietary Interface; they are a published requirement.
  - The effective retention is longer than the configured one by *B*.
- **Follow-ups:** the value of *B*; keeping the client obligations current as new ADRs add client requirements.

## Related

- [ADR-0056](0056-accepted-v1-privacy-limits.md), [eligibility.md §5](../protocols/eligibility.md#5-privacy-notes), [db/Design.md §5](../../db/Design.md#5-data-across-the-life-cycle), [security model T9, T13](../security-model.md#4-threats-and-mitigations)
