# ADR-0051: The paymaster checks BBSC state; separate allowances for voters and authorities

- **Status:** Accepted
- **Date:** 2026-10-12
- **Deciders:** Rayshomar-Core maintainers
- **Amends:** [ADR-0040](0040-per-credential-ballot-cap.md) (the PSC's per-leaf limit equals the ballot cap for voter leaves only)
- **Refines:** [ADR-0026](0026-erc4337-infrastructure.md) (what the PSC sponsors)

## Context

The [2026-10-11 review](../reviews/2026-10-11-security-ux-review.md) found two sponsorship problems:

- **[SEC-18](../reviews/2026-10-11-security-ux-review.md#sec-18-sponsored-gas-accounting-gaps):** the PSC pays for UserOps that pass validation but then revert on the BBSC. Examples are a second ballot under `single` while the first is pending, ballots after an early `stop()`, and, since [ADR-0037](0037-core-partial-first-attested-results.md), an authority partial sent before Core's.
- **[CONS-02](../reviews/2026-10-11-security-ux-review.md#cons-02-t12-is-stale), with a conflict introduced by [ADR-0040](0040-per-credential-ballot-cap.md):** the security model still said the SAC may only call `submitBallot`, although authority calls are sponsored too. ADR-0040 then set the PSC's per-leaf limit equal to the ballot cap for *every* leaf. An authority posts a round-0 message, messages to each party in each round, a final message and a partial. That easily exceeds the cap (**Proposed** default 10) and would stall the DKG.

Options considered: the PSC reads BBSC state during validation, with per-role allowances; per-role allowances only, accepting gas wasted on reverted UserOps.

## Decision

1. **Validation reads the BBSC.** The PSC is staked ([ADR-0026](0026-erc4337-infrastructure.md)), and ERC-7562 (STO-033) lets a staked paymaster read other contracts' storage during validation. `validatePaymasterUserOp` refuses to sponsor a UserOp that the BBSC's current state would refuse:
   - the BBSC phase allows the call: `Open` for ballots, `Locked` for DKG messages, `Tallying` with an open decryption window for partials;
   - under `single`, the leaf has no ballot that is pending or verified;
   - an authority partial comes after the operator's partial, and the party has not posted one yet ([ADR-0049](0049-party-bound-calls-write-once-statuses.md)).

   `TIMESTAMP` is banned during validation (ERC-7562 OP-011), so the PSC returns `validUntil` set to the end time for ballots, and to the current deadline for authority calls.
2. **Allowances per role.** The PSC classifies each UserOp by the BBSC function it calls and the leaf in its call data, which the SAC has authenticated ([ADR-0049](0049-party-bound-calls-write-once-statuses.md)).
   - **Voter leaves:** at most `max_ballots_per_leaf` sponsored UserOps ([ADR-0040](0040-per-credential-ballot-cap.md)).
   - **Authority leaves:** at most the number of messages the DKG backend needs per party, plus one partial decryption. Each backend declares that number along with its `backend_id`. **Proposed:** a small margin for retries (value ❓).
3. **Budget.** An election's sponsorship budget is sized as voters × `max_ballots_per_leaf` plus authorities × the authority allowance, priced at the target chain's gas. The fee formula itself stays ❓ ([overview §8.3](../overview.md#83-starting)).
4. Whether every target chain's bundlers accept these storage reads is checked before v1 (review FEAS-05, [contracts/Design.md §10](../../contracts/Design.md#10-open-questions)).

## Consequences

- **Positive:**
  - The common causes of reverted UserOps no longer drain the budget.
  - Authorities cannot run out of sponsorship halfway through the DKG.
  - The budget has a bounded, explainable shape.
- **Negative:**
  - PSC validation is more complex, and depends on bundlers accepting staked-paymaster storage reads, which varies by chain and provider.
  - A UserOp can still revert for reasons validation cannot see, for example two UserOps of one leaf in the same bundle.
- **Follow-ups:** the message count per backend; the retry margin; the bundler checks of review FEAS-05.

## Related

- [contracts/Design.md §4](../../contracts/Design.md#4-psc-paymaster-smart-contract), [ballot-submission.md §2.2](../protocols/ballot-submission.md#22-what-each-contract-must-check), [security model T12](../security-model.md#4-threats-and-mitigations)
