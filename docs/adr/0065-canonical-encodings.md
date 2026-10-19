# ADR-0065: Define the canonical encodings of the configuration, ballot parameters, replacements and registration statistics

- **Status:** Accepted · Amended by [ADR-0069](0069-typed-abi-encoding-of-tagged-hashes.md) (point 3: replacement hash)
- **Date:** 2026-10-16
- **Deciders:** Rayshomar-Core maintainers
- **Refines:** [BA-21](Base_Architecture.md#ba-21-approval-of-the-election-parameters) follow-up (the encoding behind `config_hash`); [BA-05](Base_Architecture.md#ba-05-ballot-types-and-tally-width) point 1 (the encoding behind `params_hash`); [BA-18](Base_Architecture.md#ba-18-registration-and-eligibility) points 3 and 5 (the **Proposed** replacement format is adopted; the statistics format is fixed)
- **Roadmap decisions:** D-03, D-04, D-20, D-21

## Context

Several hashes are computed by different parts in different languages: Core-API and the CLI in Rust, the BBSC in Solidity, browser clients through WASM. Each needs exactly one byte form ([data formats §1](../protocols/data-formats.md#1-principles)), but four of them were left open:

- `config_hash`, which every authority signs in DKG round 0 ([BA-21](Base_Architecture.md#ba-21-approval-of-the-election-parameters)): **Proposed** as `abi.encode` of the configuration struct, with no definition of the struct or of what it covers.
- `params_hash`: [ballot types §1](../protocols/ballot-types.md#1-the-ballot-type-framework) spoke of a "canonical encoding" of JSON parameters without defining one. Canonical JSON is hard to reproduce in Solidity.
- The replacement authorization of [BA-18](Base_Architecture.md#ba-18-registration-and-eligibility) point 3: format **Proposed** (`rayshomar/replace/v1`).
- The registration statistics of [BA-18](Base_Architecture.md#ba-18-registration-and-eligibility) point 5: format **Proposed** "in data formats".

Solidity ABI encoding is already the form of the eligibility leaves, the ballot metadata and the no-chain board entries, and alloy ([ADR-0064](0064-development-conventions-and-toolchain.md)) produces it in Rust from the same Solidity definitions.

## Decision

1. **Configuration and `config_hash`.** `ElectionConfig` is defined once, as a Solidity struct in `contracts/src/interfaces/`, and bound in Rust with alloy's `sol!`. It holds the configuration group of [contracts/Design.md §2.1](../../contracts/Design.md#21-state). Then

   ```
   config_hash = keccak256( abi.encode("rayshomar/config/v1", config, parties, t) )
   ```

   with the ordered party list and the threshold *t*. The eligibility root and the leaf list are not covered ([BA-21](Base_Architecture.md#ba-21-approval-of-the-election-parameters) point 6). Everything in the configuration group, the WASM digests included, is set at deployment.
2. **Ballot parameters and `params_hash`.** Each ballot type defines a Solidity-ABI parameter struct. The parameter bytes are `abi.encode(type_id, params_struct)`, where `type_id` is the type's `id` (for example `multi_choice/v1`), and `params_hash = keccak256(bytes)`. The JSON form is only the API's view of the struct.
3. **Replacement authorization.** A replacement is authorized by a signature over

   ```
   keccak256( "rayshomar/replace/v1" ‖ reg_msg_new )
   ```

   made the way the old credential's kind makes a PoP ([eligibility §2](../protocols/eligibility.md#2-registration-state-ready)).
4. **Registration statistics.** The statistics are an ABI-encoded struct with the fields of [BA-18](Base_Architecture.md#ba-18-registration-and-eligibility) point 5, published as a BlobRef ([data formats §4](../protocols/data-formats.md#4-large-data-and-blob-references)).

## Consequences

- **Positive:** every part computes the same hashes from one definition, and Rust–Solidity test vectors can check it; the BBSC can compute `configHash()` itself; the agent decodes and shows the parameters it approves with the same struct; the replacement format inherits the attempt binding of `reg_msg_new`.
- **Negative:** adding a field to the configuration or to a ballot type's parameters changes the struct and so the hashes, which needs a new version (`config/v2`, `<type>/v2`); the API needs a JSON ↔ struct mapping per ballot type.
- **Follow-ups:** the exact Solidity definitions of `ElectionConfig`, the party entry, each parameter struct and the statistics struct, in NatSpec and rustdoc as they are written.

## Implementation impact

- **Docs and requirements:**
  - Status lines of BA-05, BA-18 and BA-21.
  - [data formats §3](../protocols/data-formats.md#3-hashing-and-domain-separation): `config/v1` encoding and `replace/v1` no longer **Proposed**; adds **[DF-07]** (`config_hash`).
  - [ballot types §1](../protocols/ballot-types.md#1-the-ballot-type-framework): parameter encoding; adds **[BT-14]** (parameter bytes and `params_hash`).
  - [eligibility §2, §3, §6](../protocols/eligibility.md): adds **[EL-13]** (replacement authorization) and **[EL-14]** (statistics format); the statistics question is closed.
  - [key generation §1](../protocols/key-generation.md#1-parties-and-parameters), [contracts/Design.md §2.1](../../contracts/Design.md#21-state), [overview §12](../overview.md#12-notation-and-glossary) (*Config hash*), and [src/Design.md §5](../../src/Design.md#5-life-cycle-orchestration) (WASM digests go with the deployment).
- **Built code affected:** none.
- **Migration:** none; these are the first versions of each format.
- **Criticality:** security-critical. A mismatch lets an authority approve terms other than those the BBSC enforces, or breaks the replacement check; conformance tests with cross-implementation vectors come first.
- **Order:** `config_hash` and the statistics struct in #20 (M1-1 encodings) and #26 (M2-2 BBSC configuration); ballot parameters in #24 (M1-5) and #58 (M8-1); replacement and statistics in #59 (M8-2).

## Related

- [BA-05](Base_Architecture.md#ba-05-ballot-types-and-tally-width), [BA-18](Base_Architecture.md#ba-18-registration-and-eligibility), [BA-21](Base_Architecture.md#ba-21-approval-of-the-election-parameters), [ADR-0064](0064-development-conventions-and-toolchain.md)
- [Data formats](../protocols/data-formats.md), [ballot types](../protocols/ballot-types.md), [eligibility](../protocols/eligibility.md)
- Planning issues #20, #24, #26, #58, #59
