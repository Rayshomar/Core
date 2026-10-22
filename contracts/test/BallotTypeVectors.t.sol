// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {SingleChoiceParams} from "../src/interfaces/BallotTypes.sol";

/// @notice Recomputes every vector of test-vectors/ballot-types.json with Solidity `abi.encode`. The vectors are
/// generated with `cast` by script/ballot-type-vectors.sh; the Rust tests of `protocol` read the same file.
contract BallotTypeVectorsTest is Test {
    using stdJson for string;

    string internal json;

    function setUp() public {
        json = vm.readFile(string.concat(vm.projectRoot(), "/../test-vectors/ballot-types.json"));
    }

    function caseKey(uint256 i) internal pure returns (string memory) {
        return string.concat(".single_choice[", vm.toString(i), "]");
    }

    /// @notice [BT-14] The parameter bytes are `abi.encode(id, SingleChoiceParams)` and `params_hash` is their
    /// keccak256, for `candidates` 1, 2, 3 and 512, with and without `allowBlank`, and for the refused cases.
    function test_singleChoiceParams() public view {
        uint256 n;
        bool[2][4] memory seen; // [candidates 1, 2, 3, 512][allowBlank]
        for (; vm.keyExistsJson(json, caseKey(n)); n++) {
            string memory c = caseKey(n);
            SingleChoiceParams memory p = SingleChoiceParams(
                uint16(json.readUint(string.concat(c, ".params.candidates"))),
                json.readBool(string.concat(c, ".params.allowBlank")),
                uint8(json.readUint(string.concat(c, ".params.weighting")))
            );
            bytes memory e = abi.encode(json.readString(string.concat(c, ".id")), p);
            assertEq(e, json.readBytes(string.concat(c, ".encoded")), c);
            assertEq(keccak256(e), json.readBytes32(string.concat(c, ".hash")), c);
            if (vm.keyExistsJson(json, string.concat(c, ".refused"))) continue;
            uint256 k =
                p.candidates == 1 ? 0 : p.candidates == 2 ? 1 : p.candidates == 3 ? 2 : p.candidates == 512 ? 3 : 4;
            if (k < 4) seen[k][p.allowBlank ? 1 : 0] = true;
        }
        assertGt(n, 0);
        assertTrue(seen[0][0] && seen[1][1] && seen[2][0] && seen[2][1] && seen[3][0] && seen[3][1]);
    }
}
