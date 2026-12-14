# ADR-0075: Define the Finishing wire formats and empty tally

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** Rayshomar-Core maintainer
- **Amends:** [BA-16](Base_Architecture.md#ba-16-deadline-schedule) (the attestation window also expires when the posted count is below the minimum, even if a quorum attests).
- **Refines:** [BA-22](Base_Architecture.md#ba-22-tally-attestations), [BA-23](Base_Architecture.md#ba-23-partial-decryption-and-attested-results) and [ADR-0071](0071-canonical-tally-computation.md) (the Finishing bytes and the zero-input case).

## Context

The tally format proposed hashing a list of entry digests. The no-chain board already uses the hash of the exact bytes named by the tally BlobRef. Core, key holders and verifiers also need to agree on the bytes of partial decryptions and results. The shared tally computation returns an error for an empty counted list. Without a tally post, the attestation deadline never starts.

## Decision

1. Publish the cipher tally with the ordered entries in one versioned ABI payload. The Keccak hash of those exact bytes is both the tally BlobRef hash and the attestation target. The counted-list commitment remains separate. Verifiers check both commitments against their independently rebuilt values. The backend's internal proof digest keeps its existing encoding.
2. Wrap each partial share and its proof in a versioned ABI payload. The signed board entry supplies the session and party, and the frozen configuration supplies the backend that interprets the two fields. For `single_choice/v1`, publish a versioned ABI result with candidate counts in candidate order and an explicit blank-count presence flag. The Keccak hash of the result bytes is the result attestation target. The canonical layouts and reader checks are in [Data Formats §2.1](../protocols/data-formats.md#21-finishing-payloads).
3. Once verification ends with an empty counted list, run the same platform self-test required for any tally post. Using the approved EvK on the reference CPU path, construct `FheUint<W>` trivial zero with TFHE-rs `try_encrypt_trivial(0)` at the configured width and repeat its safe serialization for each entry required by the ballot shape. This gives one zero per candidate for `single_choice/v1` and includes an additional zero if the attempt's ballot shape enables the invalid count. Publish the empty list and this tally through the normal `postTally` path.
4. A posted count below the positive `min_counted` keeps the decryption window closed regardless of attestations. After the attestation deadline, the attempt fails with `attestation_timeout`. Zero counted ballots therefore never produce a partial or a public result. This adopts the existing no-chain failure behavior for both boards.

## Consequences

- One reproducible payload hash identifies the stored cipher tally. The outer board formats and their storage strategies continue to carry those bytes or their committed reference.
- An empty count reaches a terminal state using the configured attestation window. For an attempt below the minimum, even an attestation quorum cannot contribute a partial.
- The v1 result applies to the current unweighted `single_choice/v1` with `report_invalid = false`. The invalid-count result extension belongs to #58.

## Implementation impact

- **Docs and requirements.** [Data Formats §2.1](../protocols/data-formats.md#21-finishing-payloads) defines [DF-25], [DF-26] and [DF-27]. [Threshold Decryption §2](../protocols/threshold-decryption.md#2-flow) defines [TD-16] and [TD-17]. The contract and Core-API designs describe the same publication and timeout rules.
- **Built code affected.** The canonical tally path needs the zero-input case when used by Finishing. The existing no-chain board checks the outer commitments and already enforces the below-minimum timeout for a posted tally. Shared readers and publishers need the new inner payloads.
- **Migration.** New producers use the versioned payloads. Existing development log entries remain readable as historical entries. They are never rewritten or treated as v1 payloads unless the bytes satisfy the v1 format. No DB schema or board event change is needed for this decision.
- **Criticality.** Security-critical. Write conformance tests first for exact encodings, blob and result hash equality, malformed or wrong-shape payloads, and the empty and nonempty below-minimum cases. Check refusal to decrypt even with a quorum and failure strictly after the existing deadline.
- **Order.** #42 implements the shared Rust formats and Core-API's no-chain Finishing flow. #28 applies the commitments and timeout on the BBSC. #44 reads the tally and publishes partials with the shared formats. #45 recomputes and verifies the tally and checks partials and result bytes. The CLI slices use the shared implementation from #42.

## Related

[ADR-0069](0069-typed-abi-encoding-of-tagged-hashes.md) · [Data Formats](../protocols/data-formats.md) · [Threshold Decryption](../protocols/threshold-decryption.md) · [#42 planning decision](https://gitlab.raygostaran.ir/rayshomar/core/-/work_items/42#note_3528)
