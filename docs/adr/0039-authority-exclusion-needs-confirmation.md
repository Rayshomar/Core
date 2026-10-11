# ADR-0039: Authorities missing at Starting are excluded only with confirmation

- **Status:** Accepted
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0021](0021-credential-lifecycle.md)

## Context

Participants without a credential when Starting begins are excluded from the attempt. The [2026-10-11 review, SEC-08](../reviews/2026-10-11-security-ux-review.md#sec-08-unregistered-authorities-are-silently-dropped) found that this applies to authorities too. Dropping them silently changes who holds the key:

- with one of three configured authorities registered, *n* = 2 and *t* = 2, so Core plus that authority hold the whole key;
- with too few, *n* < *t*, and the DKG fails after deployment.

Options considered: refusing to start until every authority has registered; allowing exclusion with explicit confirmation; documenting the risk only.

## Decision

- When a start is requested, Core-API checks that every configured authority has registered a credential.
- If some have not, Core-API refuses the start and reports the missing authorities together with the resulting *n*, *t* and collusion bound. The Interface may repeat the request with an explicit confirmation that excludes them.
- **Proposed:** a scheduled start with missing authorities keeps the attempt in Ready and reports the problem until the authorities register or the Interface confirms.
- Core-API refuses any configuration with *t* > *n* after exclusion.
- The confirmation is recorded in the audit trail, and the number of excluded authorities is published with the registration statistics ([ADR-0036](0036-registration-integrity.md)).
- Voters without a credential are still excluded without confirmation.

## Consequences

- **Positive:** the set of key holders never shrinks without someone deciding it in view of the consequences.
- **Negative:** an extra decision for organizers; a scheduled start may slip.

## Related

- [eligibility.md §2](../protocols/eligibility.md#2-registration-state-ready), [security model T27](../security-model.md#4-threats-and-mitigations)
