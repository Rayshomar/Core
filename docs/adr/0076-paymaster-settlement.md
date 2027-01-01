# ADR-0076: Reserve sponsorship before execution and bound settlement costs

- **Status:** Accepted
- **Date:** 2027-01-01
- **Deciders:** Rayshomar-Core maintainer
- **Refines:** [BA-13](Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship) points 5–7 for [EntryPoint v0.8](0074-select-entrypoint-v08-provisionally.md).

## Context

EntryPoint validates a whole bundle before executing it. Charging only after execution would let multiple operations claim the same remaining budget or leaf allowance. The [v0.8 settlement code](../../research/erc4337/vendor/v08/core/EntryPoint.sol) reports cost to the PSC before the callback and final penalty. Charging that figure alone would leave the shared deposit paying the difference.

## Decision

Reserve each operation's maximum cost and consume its leaf allowance during validation. On success or revert, charge the reported cost plus a bounded settlement allowance at the effective gas price, capped at the reservation. Release the difference. The allowance covers the requested callback gas and a fixed allowance for EntryPoint overhead. The current 50,000–100,000 callback gas range and 10,000 overhead gas are provisional pending measurements.

Allow two provisional retries above the backend message count for DKG and keep one additional slot for a partial (#31, D-16).

## Consequences

The accounting charge can exceed the final receipt. The DSC can recover residual deposit funds. A missing or reverted callback leaves the full reservation charged and any outstanding leaf capacity reserved. Recheck the bounds if the EntryPoint changes and during #66.

## Implementation impact

- **Docs and requirements.** [Contracts §4](../../contracts/Design.md#4-psc-paymaster-smart-contract), ballot submission [BS-07] through [BS-11] and [BS-23]. No new requirement IDs.
- **Built code affected.** The BBSC exposes a bounded read of sponsorship state. Existing execution checks stay in place.
- **Migration.** Deploy the new board and PSC together for new attempts.
- **Criticality and order.** Security-critical conformance first in #31, before DSC integration in #32.
