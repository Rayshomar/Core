# ADR-0064: Adopt the development conventions and the contract toolchain

- **Status:** Accepted · Amended by [ADR-0070](0070-external-id-format-and-untagged-no-chain-signature-hash.md) (external IDs are 1–128 printable ASCII bytes)
- **Date:** 2026-10-16
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [BA-01](Base_Architecture.md#ba-01-decision-records-and-documentation) point 4 (the requirement-ID coverage check is adopted); [BA-13](Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship) follow-up "Solidity and EntryPoint versions" (Solidity is chosen; the EntryPoint version follows a rule applied after the #25 research)
- **Roadmap decisions:** D-01, D-05, D-18

## Context

The first milestones (M0 Foundations, M1 Protocol crate, M2 Contracts, M3 Core-API) need conventions that the design docs left **Proposed** or ❓:

- [BA-01](Base_Architecture.md#ba-01-decision-records-and-documentation) point 4 proposed a CI check of requirement-ID coverage. Without it, a mistyped or struck-through ID in code, or a ✅ marker without tests, goes unnoticed.
- [src/Design.md](../../src/Design.md), [data formats §5](../protocols/data-formats.md#5-api-and-identifier-conventions), [db/Design.md](../../db/Design.md) and [wasm/Design.md](../../wasm/Design.md) proposed the API prefix, error type, logging, metrics, ID format, EVM library, WASM bindings and module path.
- [contracts/Design.md §10](../../contracts/Design.md#10-open-questions) left the Solidity and EntryPoint versions open. The EntryPoint version depends on what the target chains' bundlers accept, which the ERC-4337 research (#25) finds out; the rest does not.

## Decision

1. **Requirement-ID coverage check in CI.** CI compares the IDs defined in `docs/protocols/` and `docs/security-model.md` with those cited in code and tests (rustdoc, NatSpec, SQL comments, test doc comments). The first version:
   - **fails** if an ID cited in code or tests does not exist in the docs, or is struck through there;
   - **fails** if an ID of a section marked ✅ is not cited by at least one test;
   - produces a **coverage report per document**.
2. **Implementation conventions:**

   | Area | Convention |
   |---|---|
   | API | Every Core-API endpoint is under `/v1` |
   | Errors | A typed error enum, mapped to HTTP responses |
   | Logs | `tracing`, structured |
   | Metrics | Prometheus |
   | IDs | UUID v7 for Core-internal identifiers |
   | EVM | alloy for chain access and ABI encoding |
   | WASM boundary | `serde-wasm-bindgen` for structured values |
   | Module downloads | `/v1/wasm/<module>/<version>/<file>` |

3. **Contract toolchain:**
   - the newest stable Solidity 0.8.x, pinned to one exact version;
   - OpenZeppelin Contracts 5.x (`MerkleProof`, `P256`, `WebAuthn`, `Create2`);
   - Safe for the DSC ([BA-14](Base_Architecture.md#ba-14-deployer-contract));
   - the EntryPoint version is the newest one the target chains' bundlers support, chosen from the #25 research and recorded by a later ADR. Until then it stays ❓.

## Consequences

- **Positive:** status markers stay trustworthy, and the report shows which requirements are untested; the first code is written once against settled conventions; one ABI library on the Rust side keeps Rust and Solidity encodings consistent ([ADR-0065](0065-canonical-encodings.md)); contract work starts before the ERC-4337 research ends.
- **Negative:** the check only sees IDs in the `[XX-nn]` form; the `protocol` crate must build for wasm32, so it can use only alloy's encoding crates (`alloy-primitives`, `alloy-sol-types`); a pinned Solidity version means deliberate upgrades.
- **Follow-ups:** the EntryPoint version after #25.

## Implementation impact

- **Docs and requirements:** status lines of BA-01 and BA-13; **Proposed** removed in [src/Design.md](../../src/Design.md) §3, §11 and §12, [data formats §5](../protocols/data-formats.md#5-api-and-identifier-conventions), [db/Design.md §1](../../db/Design.md#1-principles) and [wasm/Design.md](../../wasm/Design.md) §3 and §8; [contracts/Design.md](../../contracts/Design.md) §9 and §10. No requirement IDs added, changed or retired.
- **Built code affected:** none. The skeleton's `(StatusCode, String)` errors and unversioned `/health` route are replaced by #33.
- **Migration:** none.
- **Criticality:** low-risk.
- **Order:** coverage check in #19 (M0); conventions in #20 (M1), #33 (M3), #47 and #49 (M6); contract toolchain in #26 (M2), then the EntryPoint version from #25 for #29 and #31 (M2).

## Related

- [BA-01](Base_Architecture.md#ba-01-decision-records-and-documentation), [BA-13](Base_Architecture.md#ba-13-erc-4337-accounts-and-sponsorship), [BA-14](Base_Architecture.md#ba-14-deployer-contract), [ADR-0065](0065-canonical-encodings.md)
- Planning issues #19, #20, #25, #26, #29, #31, #33, #47, #49
