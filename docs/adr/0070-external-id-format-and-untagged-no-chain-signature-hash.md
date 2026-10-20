# ADR-0070: Restrict external IDs to printable ASCII and keep the no-chain ballot signature hash untagged

- **Status:** Accepted
- **Date:** 2026-10-20
- **Deciders:** Rayshomar-Core maintainers (owner's decisions in #93)
- **Amends:** [ADR-0064](0064-development-conventions-and-toolchain.md), which adopted the identifier conventions of [data formats §5](../protocols/data-formats.md#5-api-and-identifier-conventions): external IDs are no longer "at most 128 characters" of any text
- **Refines:** [ADR-0069](0069-typed-abi-encoding-of-tagged-hashes.md) point 6 (the no-chain ballot signature hash is an explicit exception to the tag rule of data formats §3)

## Context

The [M1-1 security review](../reviews/2026-10-20-m1-1-encodings.md) found two gaps in the formats of the M1-1 slice:

- **M1-1-02** (#89): `reg_msg` hashes the UTF-8 bytes of `external_id`, but nothing fixed its byte form. NFC and NFD forms of the same text give different hashes; `ExternalId` counted Unicode scalar values, .NET's `string.Length` counts UTF-16 units and Solidity counts bytes; control characters and bidi overrides were accepted. A PoP made over one form fails against another, and IDs can be spoofed in displays. Options: printable ASCII with a limit in bytes, or NFC without control or format characters.
- **M1-1-05** (#92): the no-chain ballot signature of [ballot submission §7](../protocols/ballot-submission.md#7-no-chain-mode) is over `keccak256(abi.encode(bytes metadata, bytes32 payload_hash))`. It has no tag of its own and no row in the §3 table, against the rule that every hashed message starts with a tag. No collision was found: the metadata starts with `rayshomar/ballot/v1`, and its length differs from every other message the same credential signs. Options: add a tag, or record the exception.

## Decision

1. **External IDs are printable ASCII.** An external ID from the Interface is 1 to 128 bytes, each in 0x21–0x7E (no space, control or non-ASCII character), so characters, bytes and UTF-16 units count the same and the bytes hashed in `reg_msg` have one form. Core-API rejects any other external ID.
2. **The no-chain ballot signature hash stays untagged.** It is `keccak256(abi.encode(bytes metadata, bytes32 payload_hash))`, as ADR-0069 point 6 defines it, and is the one explicit exception to the tag rule of data formats §3: the metadata it covers already starts with the tag `rayshomar/ballot/v1`. Data formats §3 lists it with the other hashes.

## Consequences

- **Positive:** one byte form per external ID, the same length limit in Rust, .NET and Solidity, no bidi spoofing; every hash the protocol signs is in the §3 table, with a function and a vector.
- **Negative:** the Interface can no longer pass non-ASCII or spaced IDs through; it must map its own identifiers to this alphabet (for example a UUID or a base64url string).
- **Follow-ups:** none.

## Implementation impact

- **Docs and requirements:** [data formats §3](../protocols/data-formats.md#3-hashing-and-domain-separation) (tag table and encoding table rows for the no-chain ballot signature, **[DF-20]**) and [§5](../protocols/data-formats.md#5-api-and-identifier-conventions) (external ID format, **[DF-18]**; the strict JSON text forms of #90 become **[DF-19]**); [client obligations §3](../protocols/client-obligations.md#3-registration-and-the-identity-mapping) (**[CO-34]**); [ballot submission §7](../protocols/ballot-submission.md#7-no-chain-mode); status lines of ADR-0064 and ADR-0069.
- **Built code affected:** `protocol::ids::ExternalId`, which counted characters and accepted any text; changed in the same merge request (#94), so no marker changes.
- **Migration:** none; no external ID is stored yet.
- **Criticality:** security-critical ([DF-17], [EL-04], [SM-03]); the owner waived the separate conformance MR for #93: the new vectors land with the fixes.
- **Order:** #94 (M1).

## Related

- [ADR-0064](0064-development-conventions-and-toolchain.md), [ADR-0069](0069-typed-abi-encoding-of-tagged-hashes.md), [M1-1 review](../reviews/2026-10-20-m1-1-encodings.md)
- [Data formats](../protocols/data-formats.md), [client obligations](../protocols/client-obligations.md), [ballot submission](../protocols/ballot-submission.md)
- Issues #88, #89, #90, #92, #93, #94
