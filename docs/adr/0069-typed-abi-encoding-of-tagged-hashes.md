# ADR-0069: Encode every domain-tagged hash as typed `abi.encode`

- **Status:** Accepted · Refined by [ADR-0070](0070-external-id-format-and-untagged-no-chain-signature-hash.md) (point 6: the no-chain ballot signature hash is an explicit exception to the tag rule)
- **Date:** 2026-10-19
- **Deciders:** Rayshomar-Core maintainers
- **Amends:** [BA-18](Base_Architecture.md#ba-18-registration-and-eligibility) point 1 (`reg_msg` is no longer a packed concatenation); [BA-15](Base_Architecture.md#ba-15-election-attempts-and-transitions) point 5 (`session_id`); [BA-26](Base_Architecture.md#ba-26-client-obligations-and-portability) point 3 (the receipt hash); [ADR-0065](0065-canonical-encodings.md) point 3 (the replacement hash)
- **Refines:** [BA-10](Base_Architecture.md#ba-10-deployment-targets-and-chain-trust) (field types of the no-chain board entry, and the board ID)

## Context

While planning #20 (M1-1, the hashes and encodings of the `protocol` crate), the planner found that half of the tagged hashes of [data formats §3](../protocols/data-formats.md#3-hashing-and-domain-separation) had no field types, and that one of them was ambiguous:

- **`reg_msg`** ([BA-18](Base_Architecture.md#ba-18-registration-and-eligibility) point 1) was `keccak256(tag ‖ core_instance_id ‖ election_id ‖ attempt_no ‖ external_id ‖ kind ‖ credential)`. `external_id` is a string of up to 128 characters and the credential is 64 or 20 bytes depending on its kind, so two different tuples can give the same bytes: a PoP made for one participant could be read as a PoP for another (EL-04, [security model SM-03](../security-model.md)).
- **`session_id`** ([BA-15](Base_Architecture.md#ba-15-election-attempts-and-transitions) point 5) and the **submission receipt** ([BA-26](Base_Architecture.md#ba-26-client-obligations-and-portability) point 3) are packed with no stated widths. They are not ambiguous, but two implementations could pick different widths.
- The **no-chain board ID**, which takes the place of `bbsc_address` in the ballot metadata and in `session_id` ([ballot submission §1](../protocols/ballot-submission.md#1-the-ballot-payload)), has no type.
- The **board entry** ([data formats §6](../protocols/data-formats.md#6-no-chain-board-entries)) and the **election reference** ([contracts/Design.md §2.1](../../contracts/Design.md#21-state)) have no field types, and the election reference has no domain tag, against the rule of data formats §3.
- `registration_message` in the signing table of [wasm/Design.md](../../wasm/Design.md) leaves out `attempt_no` and `kind`.

The spec therefore mixed two encodings: packed `‖` for `reg_msg`, `session_id`, the receipt and the replacement, and `abi.encode` for the ballot metadata, the board entries, the leaves and `config_hash`. Options considered for `reg_msg`: typed `abi.encode`; packed with the variable fields hashed first; packed with length prefixes. For the others: fixed widths with `abi.encodePacked`, or `abi.encode` everywhere. For the board ID: the attempt's UUID padded to an address, or an address derived by hashing.

Nothing that computes these hashes is implemented yet.

## Decision

1. **One encoding rule.** Every domain-tagged hash is `keccak256(abi.encode(tag, field₁, …, fieldₙ))`, with the tag as a Solidity `string` and each field of the type listed in [data formats §3](../protocols/data-formats.md#3-hashing-and-domain-separation). `abi.encodePacked` and `‖` are not used for any of them. Solidity and alloy's `sol-types` both produce these bytes directly.
2. **The registration message** is

   ```
   reg_msg = keccak256( abi.encode( "rayshomar/register/v1",
                 bytes32 core_instance_id, bytes16 election_id, uint32 attempt_no,
                 string external_id, uint8 kind, bytes credential ) )
   ```

   with `kind` the credential kind code of [eligibility §1](../protocols/eligibility.md#1-credentials) (1 P-256, 2 secp256k1, 3 EOA) and `credential` the stored value (P-256 `x‖y`, 64 bytes; an address, 20 bytes).
3. **The other tagged hashes:**

   | Hash | Encoding |
   |---|---|
   | Replacement | `keccak256(abi.encode("rayshomar/replace/v1", bytes32 reg_msg_new))` |
   | Ballot metadata | `abi.encode("rayshomar/ballot/v1", uint256 chain_id, address bbsc, bytes32 eligibility_leaf)` (unchanged, now typed) |
   | `session_id` | `keccak256(abi.encode("rayshomar/dkg/v1", uint256 chain_id, address bbsc))` |
   | Board entry | `keccak256(abi.encode("rayshomar/board/v1", uint64 seq, bytes32 prev_hash, uint8 kind, bytes payload, uint64 timestamp))` |
   | Receipt | `keccak256(abi.encode("rayshomar/receipt/v1", bytes32 user_op_hash, address bbsc, uint64 received_at))` |
   | Election reference | `keccak256(abi.encode("rayshomar/election/v1", bytes32 core_instance_id, bytes16 election_id, uint32 attempt_no))`, with the new tag `rayshomar/election/v1` |

   `config_hash` stays as [ADR-0065](0065-canonical-encodings.md) defines it.
4. **No-chain board ID.** In no-chain mode, `chain_id = 0` and `bbsc` is the attempt's UUID v7 left-padded to an address: `address(uint160(uint128(attempt_id)))`, that is four zero bytes followed by the UUID's 16 bytes in big-endian order.
5. **Board entry kinds** are `uint8` codes: 1 configuration, 2 ballot, 3 ballot verification, 4 DKG message, 5 cipher tally, 6 tally attestation, 7 partial decryption, 8 result, 9 transition.
6. **The no-chain ballot signature** of [ballot submission §7](../protocols/ballot-submission.md#7-no-chain-mode) is over `keccak256(abi.encode(bytes metadata, bytes32 payload_hash))`, by the same rule.

## Consequences

- **Positive:** every hash has one typed definition, so the Foundry vectors and the Rust code of #20 cannot disagree on widths; the ambiguity of `reg_msg` is gone; there is no packed-versus-ABI pitfall left; the Solidity side can recompute any of these hashes with `abi.encode`.
- **Negative:** the messages are longer (32-byte words), which costs a little gas where the BBSC or the SAC recomputes them; a WebAuthn or wallet user signs a hash, never a readable message, as before.
- **Follow-ups:** the Rust and Solidity definitions, in rustdoc and NatSpec, with the requirement ID [DF-17].

## Implementation impact

- **Docs and requirements:**
  - Status lines of BA-10, BA-15, BA-18, BA-26 and ADR-0065.
  - [Data formats §3](../protocols/data-formats.md#3-hashing-and-domain-separation): the tag table gains `rayshomar/election/v1`; a new table of every tagged hash's encoding; adds **[DF-17]**. §5: the type of `core_instance_id` and of the no-chain board ID. §6: field types and kind codes of the board entry.
  - [Eligibility §2](../protocols/eligibility.md#2-registration-state-ready) (`reg_msg`, [EL-13] wording), [key generation §1](../protocols/key-generation.md#1-parties-and-parameters) (`session_id`), [ballot submission §1 and §7](../protocols/ballot-submission.md) (metadata types, board ID, no-chain signature), [contracts/Design.md §2.1](../../contracts/Design.md#21-state) (election reference), [overview §12](../overview.md#12-notation-and-glossary) (*Session ID*), [wasm/Design.md](../../wasm/Design.md) (`registration_message` inputs).
- **Built code affected:** none.
- **Migration:** none; these are the first versions of each format, so the tags keep `/v1`.
- **Criticality:** security-critical. A wrong encoding breaks the ballot binding (SM-03) or lets a PoP or a signature be replayed in another context; conformance vectors generated with Foundry come first.
- **Order:** #20 (M1-1) implements every row; the leaves stay in #22 (M1-3), the BBSC side in #26 (M2-2).

## Related

- [BA-10](Base_Architecture.md#ba-10-deployment-targets-and-chain-trust), [BA-15](Base_Architecture.md#ba-15-election-attempts-and-transitions), [BA-18](Base_Architecture.md#ba-18-registration-and-eligibility), [BA-26](Base_Architecture.md#ba-26-client-obligations-and-portability), [ADR-0065](0065-canonical-encodings.md)
- [Data formats](../protocols/data-formats.md), [eligibility](../protocols/eligibility.md), [key generation](../protocols/key-generation.md), [ballot submission](../protocols/ballot-submission.md)
- Issues #20, #83
