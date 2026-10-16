# ADR-0068: Defer seven Proposed features after v1, archive attempts as CAR files and bound retention

- **Status:** Accepted
- **Date:** 2026-10-16
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [BA-08](Base_Architecture.md#ba-08-native-key-holder-agent) point 9 and [BA-27](Base_Architecture.md#ba-27-accepted-v1-limitations) point 3 (unattended agent); [BA-13](Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship) point 2 (Core-API's own bundler); [BA-22](Base_Architecture.md#ba-22-tally-attestations) point 5 (disagreement reports); [BA-26](Base_Architecture.md#ba-26-client-obligations-and-portability) points 3 and 6 (signed refusals, allowed origins): each is deferred after v1. [BA-11](Base_Architecture.md#ba-11-data-storage-and-availability) point 7 (the **Proposed** CAR format is adopted); [BA-19](Base_Architecture.md#ba-19-credential-life-cycle) point 6 and [BA-27](Base_Architecture.md#ba-27-accepted-v1-limitations) point 5 (the **Proposed** retention bounds are adopted)
- **Roadmap decisions:** D-19, D-24, D-25

## Context

The base architecture left several features **Proposed**. The roadmap to v1 has no room for them, and leaving them **Proposed** would keep the planner and reviewers asking whether a slice must include them. Each is an addition that v1 can do without: nothing in the hard rules depends on it.

Two smaller choices were also **Proposed**: the archive format of [BA-11](Base_Architecture.md#ba-11-data-storage-and-availability) point 7 (IPFS's CAR), and the retention bounds of [BA-19](Base_Architecture.md#ba-19-credential-life-cycle) point 6 (backups) and [BA-27](Base_Architecture.md#ba-27-accepted-v1-limitations) point 5 (request logs of the bundler endpoint).

## Decision

1. **Deferred after v1.** These are not built for v1 and stay as documented ideas:

   | Feature | Where it was **Proposed** |
   |---|---|
   | Allowed client origins per election | [BA-26](Base_Architecture.md#ba-26-client-obligations-and-portability) point 6 |
   | The eligibility cache (`eligible[leaf]`) | [Eligibility §4](../protocols/eligibility.md#4-on-chain-checks) |
   | Verifiers' signed disagreement reports | [BA-22](Base_Architecture.md#ba-22-tally-attestations) point 5 |
   | Signed refusals by Core-API's bundler endpoint | [BA-26](Base_Architecture.md#ba-26-client-obligations-and-portability) point 3 |
   | The agent's fully unattended mode, beyond running all rounds on its own after one round-0 approval | [BA-08](Base_Architecture.md#ba-08-native-key-holder-agent) point 9 |
   | Anchoring the no-chain board's head hash on a public chain | [Data formats §6](../protocols/data-formats.md#6-no-chain-board-entries) |
   | Core-API's own bundler | [BA-13](Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship) point 2 |

   In v1 the key-holder agent runs all DKG rounds on its own once the authority has approved round 0.
2. **Archive format.** The attempt archive is a CAR file (IPFS's content-addressed archive format).
3. **Retention bounds.** DB backups are kept for at most 30 days (*B* ≤ 30 days). The request logs of Core-API's bundler endpoint are kept for at most 7 days.

## Consequences

- **Positive:** v1 has a fixed scope; the CAR archive is pinned and fetched with ordinary IPFS tools and checked object by object; the effective mapping retention is at most `mapping_retention_days` + 30 days.
- **Negative:**
  - Without allowed origins, an organizer cannot limit which web clients serve passkey voters.
  - Without the cache, every re-vote pays for a Merkle proof.
  - Without disagreement reports or signed refusals, those events leave no signed evidence.
  - Without a fully unattended mode, the DKG needs every authority's agent running through all rounds.
  - Without its own bundler, Core-API needs a NaaS bundler, and permissioned chains need one from their operator.
  - Without anchoring, a rewritten no-chain board is detectable only by someone who kept an earlier copy.
  - Thirty-day backups limit how far back a database can be restored.
- **Follow-ups:** each deferred feature returns, if wanted, by its own ADR after v1.

## Implementation impact

- **Docs and requirements:**
  - Status lines of BA-08, BA-11, BA-13, BA-19, BA-22, BA-26 and BA-27.
  - Deferrals: [overview §12.3](../overview.md#123-terms) (*Allowed origins*), [eligibility §1, §4, §6](../protocols/eligibility.md), [ballot submission §2.2, §2.3](../protocols/ballot-submission.md#22-what-each-contract-must-check), [contracts/Design.md](../../contracts/Design.md) §2.1, §3 and §8, [db/Design.md §4.3](../../db/Design.md#43-election-core-owned) (`allowed_origins`), [client obligations §8](../protocols/client-obligations.md#8-conformance), [threshold decryption §3](../protocols/threshold-decryption.md#3-tally-attestations), [key generation §5](../protocols/key-generation.md#5-coordination-and-failure) ([KG-12]), [data formats §6](../protocols/data-formats.md#6-no-chain-board-entries), [src/Design.md](../../src/Design.md) §3 and §13, [wasm/Design.md §11](../../wasm/Design.md#11-open-questions), [security model §6](../security-model.md#6-hardening-ideas-and-their-status).
  - Archive: [data formats §4](../protocols/data-formats.md#4-large-data-and-blob-references) adds **[DF-16]**; [src/Design.md §13](../../src/Design.md#13-open-questions).
  - Retention: [src/Design.md](../../src/Design.md) §8, §10 and §11, [db/Design.md §5](../../db/Design.md#5-data-across-the-life-cycle), [client obligations §6](../protocols/client-obligations.md#6-privacy-and-voter-guidance), [security model §5](../security-model.md#5-limitations-and-non-goals).
- **Built code affected:** none.
- **Migration:** none.
- **Criticality:** low-risk. The archive's hash checks belong to #56's tests; retention is operational configuration.
- **Order:**
  - Deferrals: they narrow the scope of #27 (M2-3, no cache), #30 (M2-6, no origins), #44 (M5-2, agent) and #64 (M8-7, passkeys).
  - Archive: #56 (M7-7).
  - Retention: #53 (M7-4, bundler endpoint) and #63 (M8-6, cleanup and backups).

## Related

- [BA-08](Base_Architecture.md#ba-08-native-key-holder-agent), [BA-11](Base_Architecture.md#ba-11-data-storage-and-availability), [BA-13](Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship), [BA-19](Base_Architecture.md#ba-19-credential-life-cycle), [BA-22](Base_Architecture.md#ba-22-tally-attestations), [BA-26](Base_Architecture.md#ba-26-client-obligations-and-portability), [BA-27](Base_Architecture.md#ba-27-accepted-v1-limitations)
- [Security model §5, §6](../security-model.md#5-limitations-and-non-goals)
- Planning issues #27, #30, #44, #53, #56, #63, #64
