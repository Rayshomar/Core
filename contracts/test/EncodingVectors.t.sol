// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {
    BlobRef,
    Deadlines,
    ElectionConfig,
    Party,
    VerifierPolicy,
    WasmDigest
} from "../src/interfaces/ElectionConfig.sol";

/// @notice Recomputes every vector of test-vectors/encodings.json with Solidity `abi.encode`. The vectors
/// are generated with `cast` by script/encoding-vectors.sh; the Rust tests of `protocol` read the same file.
contract EncodingVectorsTest is Test {
    using stdJson for string;

    string internal json;

    function setUp() public {
        json = vm.readFile(string.concat(vm.projectRoot(), "/../test-vectors/encodings.json"));
    }

    /// @dev `.<section>[<i>]`.
    function caseKey(string memory section, uint256 i) internal pure returns (string memory) {
        return string.concat(".", section, "[", vm.toString(i), "]");
    }

    function count(string memory section) internal view returns (uint256 n) {
        while (vm.keyExistsJson(json, caseKey(section, n))) n++;
        assertGt(n, 0, section);
    }

    /// @dev Reads a `bytes16` written as 16 bytes of hex.
    function b16(string memory key) internal view returns (bytes16) {
        bytes memory b = json.readBytes(key);
        assertEq(b.length, 16, key);
        return bytes16(b);
    }

    /// @notice [DF-17] `reg_msg` for kinds 1-3, empty, 128-character and UTF-8 external IDs, single-field
    /// variations and `attempt_no` = 2^32 - 1.
    function test_regMsg() public view {
        uint256 n = count("reg_msg");
        for (uint256 i; i < n; i++) {
            string memory c = caseKey("reg_msg", i);
            bytes memory e = abi.encode(
                "rayshomar/register/v1",
                json.readBytes32(string.concat(c, ".core_instance_id")),
                b16(string.concat(c, ".election_id")),
                uint32(json.readUint(string.concat(c, ".attempt_no"))),
                json.readString(string.concat(c, ".external_id")),
                uint8(json.readUint(string.concat(c, ".kind"))),
                json.readBytes(string.concat(c, ".credential"))
            );
            assertEq(e, json.readBytes(string.concat(c, ".encoded")), c);
            assertEq(keccak256(e), json.readBytes32(string.concat(c, ".hash")), c);
        }
    }

    /// @notice [DF-17] Two `reg_msg` tuples with equal bytes under the old packed form get different
    /// hashes under `abi.encode` (ADR-0069).
    function test_regMsgPackedCollision() public view {
        bytes32[2] memory packed;
        bytes32[2] memory hashes;
        uint256 found;
        for (uint256 i; i < count("reg_msg"); i++) {
            string memory c = caseKey("reg_msg", i);
            if (!vm.keyExistsJson(json, string.concat(c, ".packed_hash"))) continue;
            packed[found] = keccak256(
                abi.encodePacked(
                    "rayshomar/register/v1",
                    json.readBytes32(string.concat(c, ".core_instance_id")),
                    b16(string.concat(c, ".election_id")),
                    uint32(json.readUint(string.concat(c, ".attempt_no"))),
                    json.readString(string.concat(c, ".external_id")),
                    uint8(json.readUint(string.concat(c, ".kind"))),
                    json.readBytes(string.concat(c, ".credential"))
                )
            );
            assertEq(packed[found], json.readBytes32(string.concat(c, ".packed_hash")), c);
            hashes[found++] = json.readBytes32(string.concat(c, ".hash"));
        }
        assertEq(found, 2);
        assertEq(packed[0], packed[1]);
        assertNotEq(hashes[0], hashes[1]);
    }

    /// @notice [DF-17] Ballot metadata bytes, on chain, in no-chain mode, single-field variations and
    /// `chain_id` = 2^64 (a decimal string in the JSON).
    function test_ballotMetadata() public view {
        uint256 n = count("ballot_metadata");
        for (uint256 i; i < n; i++) {
            string memory c = caseKey("ballot_metadata", i);
            bytes memory e = abi.encode(
                "rayshomar/ballot/v1",
                json.readUint(string.concat(c, ".chain_id")),
                json.readAddress(string.concat(c, ".bbsc")),
                json.readBytes32(string.concat(c, ".eligibility_leaf"))
            );
            assertEq(e, json.readBytes(string.concat(c, ".encoded")), c);
        }
    }

    /// @notice [DF-17] `session_id`, on chain, in no-chain mode, single-field variations and `chain_id` = 2^64.
    function test_sessionId() public view {
        uint256 n = count("session_id");
        for (uint256 i; i < n; i++) {
            string memory c = caseKey("session_id", i);
            bytes memory e = abi.encode(
                "rayshomar/dkg/v1",
                json.readUint(string.concat(c, ".chain_id")),
                json.readAddress(string.concat(c, ".bbsc"))
            );
            assertEq(e, json.readBytes(string.concat(c, ".encoded")), c);
            assertEq(keccak256(e), json.readBytes32(string.concat(c, ".hash")), c);
        }
    }

    /// @notice [DF-17] Board entry hashes, kinds 1 and 9, each entry chained to the previous one.
    function test_boardEntry() public view {
        uint256 n = count("board_entry");
        bytes32 prev;
        for (uint256 i; i < n; i++) {
            string memory c = caseKey("board_entry", i);
            assertEq(json.readUint(string.concat(c, ".seq")), i, c);
            assertEq(json.readBytes32(string.concat(c, ".prev_hash")), prev, c);
            bytes memory e = abi.encode(
                "rayshomar/board/v1",
                uint64(json.readUint(string.concat(c, ".seq"))),
                prev,
                uint8(json.readUint(string.concat(c, ".kind"))),
                json.readBytes(string.concat(c, ".payload")),
                uint64(json.readUint(string.concat(c, ".timestamp")))
            );
            assertEq(e, json.readBytes(string.concat(c, ".encoded")), c);
            prev = keccak256(e);
            assertEq(prev, json.readBytes32(string.concat(c, ".hash")), c);
        }
    }

    /// @notice [DF-17] Board entry hashes with `seq` and `timestamp` = 2^64 - 1, outside the chain above.
    function test_boardEntryBounds() public view {
        uint256 n = count("board_entry_bounds");
        for (uint256 i; i < n; i++) {
            string memory c = caseKey("board_entry_bounds", i);
            bytes memory e = abi.encode(
                "rayshomar/board/v1",
                uint64(json.readUint(string.concat(c, ".seq"))),
                json.readBytes32(string.concat(c, ".prev_hash")),
                uint8(json.readUint(string.concat(c, ".kind"))),
                json.readBytes(string.concat(c, ".payload")),
                uint64(json.readUint(string.concat(c, ".timestamp")))
            );
            assertEq(e, json.readBytes(string.concat(c, ".encoded")), c);
            assertEq(keccak256(e), json.readBytes32(string.concat(c, ".hash")), c);
        }
        assertEq(json.readUint(string.concat(caseKey("board_entry_bounds", 0), ".seq")), type(uint64).max);
        assertEq(json.readUint(string.concat(caseKey("board_entry_bounds", 1), ".timestamp")), type(uint64).max);
    }

    /// @notice [DF-17] Submission receipt hash.
    function test_receipt() public view {
        uint256 n = count("receipt");
        for (uint256 i; i < n; i++) {
            string memory c = caseKey("receipt", i);
            bytes memory e = abi.encode(
                "rayshomar/receipt/v1",
                json.readBytes32(string.concat(c, ".user_op_hash")),
                json.readAddress(string.concat(c, ".bbsc")),
                uint64(json.readUint(string.concat(c, ".received_at")))
            );
            assertEq(e, json.readBytes(string.concat(c, ".encoded")), c);
            assertEq(keccak256(e), json.readBytes32(string.concat(c, ".hash")), c);
        }
    }

    /// @notice [DF-17] Election reference, with `attempt_no` = 2^32 - 1.
    function test_electionRef() public view {
        uint256 n = count("election_ref");
        for (uint256 i; i < n; i++) {
            string memory c = caseKey("election_ref", i);
            bytes memory e = abi.encode(
                "rayshomar/election/v1",
                json.readBytes32(string.concat(c, ".core_instance_id")),
                b16(string.concat(c, ".election_id")),
                uint32(json.readUint(string.concat(c, ".attempt_no")))
            );
            assertEq(e, json.readBytes(string.concat(c, ".encoded")), c);
            assertEq(keccak256(e), json.readBytes32(string.concat(c, ".hash")), c);
        }
    }

    /// @notice [DF-20] No-chain ballot signature hash `keccak256(abi.encode(bytes metadata, bytes32 payload_hash))`,
    /// untagged (ADR-0069 point 6, ADR-0070), over the no-chain ballot metadata vector.
    function test_noChainBallotSignature() public view {
        uint256 n = count("no_chain_ballot_signature");
        for (uint256 i; i < n; i++) {
            string memory c = caseKey("no_chain_ballot_signature", i);
            bytes memory metadata = json.readBytes(string.concat(c, ".metadata"));
            assertEq(metadata, json.readBytes(string.concat(caseKey("ballot_metadata", 1), ".encoded")), c);
            bytes memory e = abi.encode(metadata, json.readBytes32(string.concat(c, ".payload_hash")));
            assertEq(e, json.readBytes(string.concat(c, ".encoded")), c);
            assertEq(keccak256(e), json.readBytes32(string.concat(c, ".hash")), c);
        }
    }

    /// @notice [DF-17] [EL-04] [SM-03] Every single-field variation differs from its base case in exactly the
    /// named field, and its encoding (checked against `abi.encode` by the tests above) differs.
    function test_singleFieldVariations() public view {
        string[] memory reg = new string[](6);
        (reg[0], reg[1], reg[2]) = ("core_instance_id", "election_id", "attempt_no");
        (reg[3], reg[4], reg[5]) = ("external_id", "kind", "credential");
        checkVariations("reg_msg", reg, 6);
        string[] memory meta = new string[](3);
        (meta[0], meta[1], meta[2]) = ("chain_id", "bbsc", "eligibility_leaf");
        checkVariations("ballot_metadata", meta, 3);
        string[] memory sess = new string[](2);
        (sess[0], sess[1]) = ("chain_id", "bbsc");
        checkVariations("session_id", sess, 2);
        string[] memory eref = new string[](3);
        (eref[0], eref[1], eref[2]) = ("core_instance_id", "election_id", "attempt_no");
        checkVariations("election_ref", eref, 1);
    }

    /// @notice [DF-17] No-chain board ID: `address(uint160(uint128(attempt_id)))` (ADR-0069 point 4).
    function test_boardId() public view {
        uint256 n = count("board_id");
        for (uint256 i; i < n; i++) {
            string memory c = caseKey("board_id", i);
            bytes16 attemptId = b16(string.concat(c, ".attempt_id"));
            assertEq(address(uint160(uint128(attemptId))), json.readAddress(string.concat(c, ".board_id")), c);
        }
    }

    /// @notice [DF-05] BlobRef ABI encoding, and the hash check accepts the matching bytes only.
    function test_blobRef() public view {
        uint256 n = count("blob_ref");
        bool sawMatch;
        bool sawMismatch;
        for (uint256 i; i < n; i++) {
            string memory c = caseKey("blob_ref", i);
            BlobRef memory r = readBlobRef(c);
            assertEq(abi.encode(r), json.readBytes(string.concat(c, ".encoded")), c);
            bytes memory data = json.readBytes(string.concat(c, ".data"));
            bool matches = keccak256(data) == r.hash && data.length == r.size;
            assertEq(matches, json.readBool(string.concat(c, ".matches")), c);
            if (matches) sawMatch = true;
            else sawMismatch = true;
        }
        assertTrue(sawMatch && sawMismatch);
    }

    /// @notice [DF-07] `config_hash` over the ElectionConfig, the party list and t; no eligibility root.
    function test_configHash() public view {
        uint256 n = count("config_hash");
        for (uint256 i; i < n; i++) {
            string memory c = caseKey("config_hash", i);
            ElectionConfig memory config = readConfig(string.concat(c, ".config"));
            assertEq(keccak256(json.readBytes(string.concat(c, ".ballot_params_data"))), config.ballotParams.hash, c);
            bytes memory e = abi.encode(
                "rayshomar/config/v1",
                config,
                readParties(string.concat(c, ".parties")),
                uint8(json.readUint(string.concat(c, ".t")))
            );
            assertEq(e, json.readBytes(string.concat(c, ".encoded")), c);
            assertEq(keccak256(e), json.readBytes32(string.concat(c, ".hash")), c);
        }
    }

    /// @dev Checks the `expected` cases of `section` that name a `differs_from` base: exactly their `field`
    /// among `inputs` differs from the base, and the encoded bytes differ.
    function checkVariations(string memory section, string[] memory inputs, uint256 expected) internal view {
        uint256 n = count(section);
        uint256 found;
        for (uint256 i; i < n; i++) {
            string memory c = caseKey(section, i);
            if (!vm.keyExistsJson(json, string.concat(c, ".differs_from"))) continue;
            string memory base = caseKey(section, indexOf(section, json.readString(string.concat(c, ".differs_from"))));
            bytes32 field = keccak256(bytes(json.readString(string.concat(c, ".field"))));
            uint256 differing;
            for (uint256 j; j < inputs.length; j++) {
                bool same = keccak256(vm.parseJson(json, string.concat(c, ".", inputs[j])))
                    == keccak256(vm.parseJson(json, string.concat(base, ".", inputs[j])));
                assertEq(same, keccak256(bytes(inputs[j])) != field, string.concat(c, ".", inputs[j]));
                if (!same) differing++;
            }
            assertEq(differing, 1, c);
            assertNotEq(
                keccak256(json.readBytes(string.concat(c, ".encoded"))),
                keccak256(json.readBytes(string.concat(base, ".encoded"))),
                c
            );
            found++;
        }
        assertEq(found, expected, section);
    }

    /// @dev Index of the case named `name` in `section`.
    function indexOf(string memory section, string memory name) internal view returns (uint256 i) {
        uint256 n = count(section);
        for (; i < n; i++) {
            if (
                keccak256(bytes(json.readString(string.concat(caseKey(section, i), ".name")))) == keccak256(bytes(name))
            ) {
                return i;
            }
        }
        revert(string.concat("no case ", name));
    }

    function readBlobRef(string memory k) internal view returns (BlobRef memory r) {
        r.strategy = uint8(json.readUint(string.concat(k, ".strategy")));
        r.hash = json.readBytes32(string.concat(k, ".hash"));
        r.size = uint64(json.readUint(string.concat(k, ".size")));
        r.uri = json.readString(string.concat(k, ".uri"));
    }

    function readParties(string memory k) internal view returns (Party[] memory p) {
        uint256 n;
        while (vm.keyExistsJson(json, string.concat(k, "[", vm.toString(n), "]"))) n++;
        p = new Party[](n);
        for (uint256 i; i < n; i++) {
            string memory e = string.concat(k, "[", vm.toString(i), "]");
            p[i] = Party(
                json.readBytes32(string.concat(e, ".leaf")),
                uint8(json.readUint(string.concat(e, ".kind"))),
                json.readBytes(string.concat(e, ".credential"))
            );
        }
    }

    function readWasmDigests(string memory k) internal view returns (WasmDigest[] memory d) {
        uint256 n;
        while (vm.keyExistsJson(json, string.concat(k, "[", vm.toString(n), "]"))) n++;
        d = new WasmDigest[](n);
        for (uint256 i; i < n; i++) {
            string memory e = string.concat(k, "[", vm.toString(i), "]");
            d[i] = WasmDigest(json.readString(string.concat(e, ".name")), json.readBytes32(string.concat(e, ".digest")));
        }
    }

    function readConfig(string memory k) internal view returns (ElectionConfig memory c) {
        c.electionRef = json.readBytes32(string.concat(k, ".electionRef"));
        c.name = json.readString(string.concat(k, ".name"));
        c.startTime = uint64(json.readUint(string.concat(k, ".startTime")));
        c.endTime = uint64(json.readUint(string.concat(k, ".endTime")));
        c.ballotTypeId = json.readString(string.concat(k, ".ballotTypeId"));
        c.ballotParams = readBlobRef(string.concat(k, ".ballotParams"));
        c.tallyWidth = uint8(json.readUint(string.concat(k, ".tallyWidth")));
        c.revotePolicy = uint8(json.readUint(string.concat(k, ".revotePolicy")));
        c.storageStrategy = uint8(json.readUint(string.concat(k, ".storageStrategy")));
        c.protocolVersion = json.readString(string.concat(k, ".protocolVersion"));
        c.tfheVersion = json.readString(string.concat(k, ".tfheVersion"));
        c.tfheParams = json.readString(string.concat(k, ".tfheParams"));
        c.backendId = json.readString(string.concat(k, ".backendId"));
        c.zkComputeLoad = uint8(json.readUint(string.concat(k, ".zkComputeLoad")));
        c.reportInvalid = json.readBool(string.concat(k, ".reportInvalid"));
        c.wasmDigests = readWasmDigests(string.concat(k, ".wasmDigests"));
        c.coreOperator = json.readAddress(string.concat(k, ".coreOperator"));
        c.dsc = json.readAddress(string.concat(k, ".dsc"));
        c.sacs = json.readAddressArray(string.concat(k, ".sacs"));
        string memory v = string.concat(k, ".verifierPolicy");
        c.verifierPolicy = VerifierPolicy(
            json.readAddressArray(string.concat(v, ".verifiers")),
            uint16(json.readUint(string.concat(v, ".q"))),
            uint32(json.readUint(string.concat(v, ".minCounted")))
        );
        c.maxBallotsPerLeaf = uint16(json.readUint(string.concat(k, ".maxBallotsPerLeaf")));
        string memory d = string.concat(k, ".deadlines");
        c.deadlines = Deadlines(
            uint32(json.readUint(string.concat(d, ".dkgRoundSecs"))),
            uint32(json.readUint(string.concat(d, ".verificationWindowSecs"))),
            uint32(json.readUint(string.concat(d, ".attestationWindowSecs"))),
            uint32(json.readUint(string.concat(d, ".decryptionWindowSecs"))),
            uint32(json.readUint(string.concat(d, ".resultWindowSecs")))
        );
        c.chainPermissioned = json.readBool(string.concat(k, ".chainPermissioned"));
    }
}
