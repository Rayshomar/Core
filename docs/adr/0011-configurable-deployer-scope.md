# ADR-0011: Configurable deployer (DSC) scope

- **Status:** Accepted · Refined by [ADR-0023](0023-dsc-safe-module-budgeted-operator.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers

## Context

The DSC deploys contracts and holds the funds that pay for an election. It could belong to one organization and be reused across its elections, exist per election, or be a single DSC run by the Core operator for everyone.

## Decision

All three scopes are supported and chosen per organization or election:

| Scope | Owners (multisig) | Reuse |
|---|---|---|
| `organization` | The organization's chosen signers | All the organization's elections; SACs reusable |
| `election` | The election's chosen signers | One election |
| `operator` | The Core operator | All elections on that Core deployment |

Core-API is **multi-tenant**: elections belong to an organization.

## Consequences

- **Positive:** fits self-service customers, enterprise customers and managed offerings.
- **Negative:**
  - The DSC must support configurable owners and threshold.
  - Core must track which DSC funds which election and run the fee check per DSC.
- **Follow-ups:** the exact permissions of Core-API's operator role on the DSC are ❓ open ([ADR-0014](0014-interface-driven-governance.md)).

## Related

- [contracts/Design.md](../../contracts/Design.md), [db/Design.md](../../db/Design.md)
