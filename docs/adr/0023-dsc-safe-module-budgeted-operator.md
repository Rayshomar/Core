# ADR-0023: DSC as a Safe module with a budgeted operator

- **Status:** Accepted · Refined by [ADR-0054](0054-readiness-report-and-organizer-guide.md)
- **Date:** 2026-10-11
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0011](0011-configurable-deployer-scope.md)

## Context

The DSC holds an organization's (or election's, or operator's) funds and deploys contracts. Open points were how much Core's operator key may do, and whether the DSC can be upgraded.

## Decision

- **Funds sit in an audited Safe multisig** owned by the DSC owners. The **DSC logic is a Safe module** that the owners can replace, which makes the logic upgradeable without putting a proxy over the funds.
- **Core's operator is budgeted:**
  - it may deploy and configure election contracts and fund the PSC deposit within per-election budgets the owners approved;
  - withdrawals, owner changes, budget approvals and module changes require the multisig.

## Consequences

- **Positive:** reuses audited wallet code; the owners keep control of funds; Interface-driven elections still run without manual signing as long as a budget exists.
- **Negative:**
  - Owners must approve a budget before an election can start (one extra step per election or per budget period).
  - Module replacement is powerful and must be reviewed carefully.

## Related

- [contracts/Design.md §5](../../contracts/Design.md#5-dsc-deployer-smart-contract)
