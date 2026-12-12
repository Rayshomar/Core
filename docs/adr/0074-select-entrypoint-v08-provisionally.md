# ADR-0074: Select EntryPoint v0.8 provisionally for the first public L2 targets

- **Status:** Proposed; owner decision and public provider matrix pending
- **Date:** 2026-12-12
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [ADR-0064](0064-development-conventions-and-toolchain.md) point 3 and [BA-13](Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship) follow-up “Solidity and EntryPoint versions”
- **Roadmap decision:** D-18

## Context

The [FEAS-05 assessment](../reviews/2026-12-12-erc4337-feasibility.md) has local direct EntryPoint execution but no public testnet or NaaS validation. [Alchemy](https://www.alchemy.com/docs/wallets/reference/bundler-faqs) documents support through v0.8. [Pimlico Alto](https://docs.pimlico.io/references/bundler/self-host) documents v0.9 in its self-host implementation, without proving hosted v0.9 availability on both chosen L2s. Under ADR-0064's newest-common-supported-version rule, v0.8 is the highest version supported by the available documentation for the intended two-provider route. The rule cannot be conclusively applied until live `eth_supportedEntryPoints` and deployments are checked.

## Decision

**Proposed:** Use canonical EntryPoint **v0.8** for the first Base Sepolia and OP Sepolia SAC/PSC implementation. Verify the canonical code and actual bundler `eth_supportedEntryPoints` before deployment, and revisit this proposal when the [deferred matrix](../../research/erc4337/results/SUMMARY.md) is available. Do not treat documentation or local `handleOps` execution as provider acceptance.

The SAC design relies on staking for many concurrent nonce keys. The PSC design relies on sufficient stake and unstake delay for STO-033 read-only BBSC storage access. P-256 validation uses the `0x100` precompile where available and an explicit Solidity fallback otherwise. Ballot UserOps must remain below a measured provider payload limit; no universal limit or SAC batch size is selected yet. Fee estimation must include measured C3/C4 receipt gas and L1 data fees.

If a target provider rejects a staked shared sender, STO-033 storage reads, P-256 validation, or ballot-sized calldata, **no BA-13 change is decided here**. The owner must choose among another provider, another target chain, a changed SAC/PSC path, or deferral of that target, with a new ADR for a changed design. #29 and #31 wait for that choice.

## Consequences

- **Positive:** v0.8 has a documented two-provider implementation path and the local fixture passes direct EntryPoint tests.
- **Negative:** no tested two-provider target-chain path exists yet; provider policy and minimums can change.
- **Follow-ups:** run C1–C5 per public chain × provider × supported version, including refusal reruns and receipt gas; confirm or revise this proposal before production deployment.

## Implementation impact

- **Docs and requirements:** link the provisional report and matrix in `contracts/Design.md` §§7, 8 and 10. No requirement ID changes; open questions stay open.
- **Built code affected:** none; the #118 fixture is disposable research code.
- **Migration:** none; no production EntryPoint deployments or accounts exist.
- **Criticality:** security-critical for eventual SAC/PSC implementation; conformance tests precede it.
- **Order:** #26 pins the v0.8 base-contract source and keeps the version replaceable until confirmation. #29 implements the shared staked SAC and benchmarks batch size. #30 applies measured chain fees and payload ceilings. #31 implements the staked PSC and tests STO-033 with each target bundler. #32 deploys only to chains whose code and bundler matrix passed. #29 and #31 stop for an owner decision if a BA-13 premise fails.

## Related

- [FEAS-05](../reviews/2026-10-11-security-ux-review.md#feas-05-erc-4337-validation-constraints)
- [Provisional assessment](../reviews/2026-12-12-erc4337-feasibility.md)
- [Deferred matrix](../../research/erc4337/results/SUMMARY.md)
- [BA-13](Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship)
