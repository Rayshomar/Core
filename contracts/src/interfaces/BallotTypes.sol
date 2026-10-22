// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

/// @title Parameter structs of the ballot types
/// @notice One Solidity-ABI struct per ballot type (docs/protocols/ballot-types.md §2). Defined once here and
/// bound in Rust with alloy's `sol!` (ADR-0065 point 2), so Solidity and Rust ABI-encode the same bytes.
/// @dev [BT-14] The parameter bytes are `abi.encode(string id, params)` and `params_hash = keccak256` of them.
/// Adding, removing or reordering a field changes `params_hash` and so needs a new type version (`<type>/v2`).

/// @notice Parameters of `single_choice/v1` (ballot types §2.1).
/// @dev Valid parameters: `1 <= candidates <= 512` (`MAX_BALLOT_BLOCKS` of `protocol::fhe`, **Proposed**) and
/// `weighting = 0` until `scale` and `budget` are built (#58).
struct SingleChoiceParams {
    /// @dev Number of candidates *J*, one `FheBool` entry each.
    uint16 candidates;
    /// @dev Whether a ballot without a choice is valid (a blank vote).
    bool allowBlank;
    /// @dev Weighting of ballot types §1.3: `0` none, `1` scale, `2` budget.
    uint8 weighting;
}
