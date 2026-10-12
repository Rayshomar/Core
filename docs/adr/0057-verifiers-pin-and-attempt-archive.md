# ADR-0057: Verifiers pin the public objects they check; Core-API archives each attempt

- **Status:** Accepted
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0027](0027-ipfs-client-uploads.md) (who pins), [ADR-0042](0042-ballots-stay-on-chain.md) (availability of the remaining off-chain objects)

## Context

P6 promises that every result can be re-verified from public data. Since [ADR-0042](0042-ballots-stay-on-chain.md), ballots are always on chain. The other large public objects can still be on IPFS, pinned only by Core-API:

- the EvK, the CRS and possibly the EK;
- DKG messages;
- the leaf list and the registration statistics;
- the cipher tally and the partial decryptions.

The [2026-10-11 review, FEAS-06](../reviews/2026-10-11-security-ux-review.md#feas-06-ipfs-pinning-is-not-permanent) found that verification depends on that pinning. Since then, `rayshomar-cli verify` also re-checks the DKG transcript ([ADR-0044](0044-signed-release-manifest.md)), and the tally-width check needs the leaf list ([ADR-0043](0043-everyone-checks-tally-width.md)). If Core stops operating, audits break.

Options considered: verifiers pin what they fetch, plus an archive from Core-API; a paid permanent archival layer; documentation only.

## Decision

- **Verifiers pin what they check.** `rayshomar-cli attest-tally` and `attest-result` pin, by default, every off-chain object they fetch ([ADR-0033](0033-attestations-re-verify-every-ballot.md), [ADR-0037](0037-core-partial-first-attested-results.md)). With *k* ≥ 2, that gives at least two copies independent of Core. Verifiers keep them for a period still to be set (❓). `rayshomar-cli verify` can pin as well (opt-in).
- **Core-API archives each attempt.** When an attempt reaches a terminal state after deployment, Core-API exports an **archive** holding every off-chain object its BBSC references, and pins it. Every object in the archive is checked against its hash on the BBSC, so the archive needs no trust and no on-chain reference. Core-API offers it to the Interface, verifiers and auditors, so they can keep copies. **Proposed:** IPFS's CAR archive format.
- A paid permanent archival layer is not adopted.

## Consequences

- **Positive:**
  - Verification survives Core's shutdown.
  - The cost is low, because verifiers already fetch every object.
- **Negative:**
  - Verifiers carry storage costs; the EvK alone is tens to hundreds of MB per attempt.
  - P6 still holds only as long as someone keeps a copy.
- **Follow-ups:** the pinning period for verifiers; the archive format.

## Related

- [data-formats.md §4](../protocols/data-formats.md#4-large-data-and-blob-references), [src/Design.md §6](../../src/Design.md#6-background-workers), [security model S8](../security-model.md#3-security-properties)
