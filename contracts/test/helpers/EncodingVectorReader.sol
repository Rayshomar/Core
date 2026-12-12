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
} from "../../src/interfaces/ElectionConfig.sol";

/// @notice Shared reader for test-vectors/encodings.json.
abstract contract EncodingVectorReader is Test {
    using stdJson for string;

    string internal json;

    function setUp() public virtual {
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
