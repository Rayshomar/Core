# ADR-0050: Registration messages are bound to the attempt

- **Status:** Accepted
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0021](0021-credential-lifecycle.md) (carried-over registrations keep their original proof of possession), [ADR-0036](0036-registration-integrity.md) (the replacement authorization inherits the binding)

## Context

The registration message `reg_msg` binds a credential to one participant of one election, but not to an attempt ([eligibility §2](../protocols/eligibility.md#2-registration-state-ready)). The [2026-10-11 review, SEC-16](../reviews/2026-10-11-security-ux-review.md#sec-16-the-proof-of-possession-is-not-fresh) found that:

- after a reset meant to purge compromised credentials ([ADR-0021](0021-credential-lifecycle.md)), anyone holding an old `(credential, PoP)` pair can register it again as a first registration. Core-API and the Interface both stored such pairs;
- the replacement authorization of [ADR-0036](0036-registration-integrity.md) signs the new `reg_msg`, so it inherits the same gap.

Options considered: adding the attempt number to `reg_msg`; a one-time challenge issued by Core-API; documentation only.

## Decision

- `reg_msg` includes the attempt number:

  ```
  reg_msg = keccak256( "rayshomar/register/v1"
                     ‖ core_instance_id ‖ election_id ‖ attempt_no ‖ external_id
                     ‖ kind ‖ credential )
  ```

  Nothing is implemented yet, so the domain tag stays `v1`.
- Core-API accepts a new registration, or a replacement, only with a PoP made for the current attempt.
- A registration carried over to a new attempt ([ADR-0021](0021-credential-lifecycle.md)) keeps its original PoP. Core-API stores the attempt number the PoP was made for and verifies it against that number.
- The replacement authorization signs `reg_msg_new` ([ADR-0036](0036-registration-integrity.md), format still **Proposed**), so it is bound to the attempt as well.
- A one-time challenge from Core-API is not adopted. It would add a round trip to every registration path and stored nonces, for little gain over the attempt number.

## Consequences

- **Positive:** old proofs of possession and replacement authorizations cannot be replayed in a later attempt.
- **Negative:** a participant who registers the same key again after a reset must sign once more; clients need the attempt number, which Core-API provides.

## Related

- [eligibility.md §2](../protocols/eligibility.md#2-registration-state-ready), [data-formats.md §3](../protocols/data-formats.md#3-hashing-and-domain-separation), [security model T23](../security-model.md#4-threats-and-mitigations)
