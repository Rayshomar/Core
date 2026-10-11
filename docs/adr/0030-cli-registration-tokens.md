# ADR-0030: One-time registration tokens for direct registration

- **Status:** Accepted · Refined by [ADR-0032](0032-native-key-holder-agent.md), [ADR-0036](0036-registration-integrity.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0015](0015-native-cli-for-direct-participation.md)

## Context

A participant using `rayshomar-cli` needs to register a credential without the Interface's UI, but only the Interface knows who the participant is.

## Decision

- The Interface issues a **one-time registration token** bound to (election, external ID), with an expiry.
- The CLI (or any client) calls Core-API's registration endpoint directly with the token, the credential and the PoP.
- Core-API stores only the token's hash, accepts each token once, and learns no identity ([P1](0003-core-design-principles.md)).

## Consequences

- **Positive:** direct participation without the Interface's UI; identity stays with the Interface.
- **Negative:** a new endpoint and table; tokens must be delivered securely by the Interface.

## Related

- [eligibility.md §2](../protocols/eligibility.md#2-registration-state-ready), [db/Design.md](../../db/Design.md)
