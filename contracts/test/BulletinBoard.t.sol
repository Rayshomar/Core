// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {stdJson} from "forge-std/StdJson.sol";
import {BulletinBoard} from "../src/BulletinBoard.sol";
import {
    BlobRef,
    ConfigurationPayloads,
    DkgRecord,
    ElectionConfig,
    Eligibility,
    IBulletinBoard,
    KeyPayloads,
    Party,
    PublishedKeys
} from "../src/interfaces/IBulletinBoard.sol";
import {WasmDigest} from "../src/interfaces/ElectionConfig.sol";
import {EncodingVectorReader} from "./helpers/EncodingVectorReader.sol";

contract BulletinBoardConformanceTest is EncodingVectorReader {
    using stdJson for string;

    address internal constant DSC = address(0x100);
    address internal constant OPERATOR = address(0x200);
    address internal constant SAC = address(0x300);
    address internal constant OUTSIDER = address(0x400);
    bytes32 internal constant AUTHORITY = bytes32(uint256(1));
    bytes32 internal constant OTHER_AUTHORITY = bytes32(uint256(2));
    uint16 internal constant BROADCAST = type(uint16).max;
    uint64 internal constant END = 2000;

    function setUp() public override {
        super.setUp();
        vm.warp(1000);
    }

    function newBoard(address deployer) internal returns (BulletinBoard board) {
        vm.prank(deployer);
        board = new BulletinBoard();
    }

    function exampleConfig(uint8 strategy) internal pure returns (ElectionConfig memory config) {
        config.name = "BBSC conformance";
        config.startTime = 1000;
        config.endTime = END;
        config.ballotTypeId = "single_choice/v1";
        config.ballotParams = blob(strategy, "parameters");
        config.storageStrategy = strategy;
        config.backendId = "production-example/v1";
        config.coreOperator = OPERATOR;
        config.dsc = DSC;
        config.sacs = new address[](1);
        config.sacs[0] = SAC;
        config.verifierPolicy.verifiers = new address[](2);
        config.verifierPolicy.verifiers[0] = address(0x501);
        config.verifierPolicy.verifiers[1] = address(0x502);
        config.verifierPolicy.q = 2;
        config.wasmDigests = new WasmDigest[](0);
    }

    function exampleParties() internal pure returns (Party[] memory parties) {
        parties = new Party[](3);
        parties[0] = Party(AUTHORITY, 2, abi.encodePacked(address(0x601)));
        parties[1] = Party(OTHER_AUTHORITY, 2, abi.encodePacked(address(0x602)));
        parties[2] = Party(0, 2, abi.encodePacked(OPERATOR));
    }

    function exampleEligibility(uint8 strategy) internal pure returns (Eligibility memory) {
        return Eligibility(keccak256("root"), blob(strategy, "leaves"), blob(strategy, "registrations"), 5, 2);
    }

    function configPayloads(uint8 strategy) internal pure returns (ConfigurationPayloads memory payloads) {
        if (strategy != 3) return ConfigurationPayloads("parameters", "leaves", "registrations");
    }

    function blob(uint8 strategy, bytes memory payload) internal pure returns (BlobRef memory) {
        return BlobRef(strategy, keccak256(payload), uint64(payload.length), strategy == 3 ? "ipfs://bafytest" : "");
    }

    function initialize(BulletinBoard board, ElectionConfig memory config, Party[] memory parties, uint8 t) internal {
        vm.prank(config.dsc);
        board.initialize(
            config, parties, t, exampleEligibility(config.storageStrategy), configPayloads(config.storageStrategy)
        );
    }

    function locked(uint8 strategy) internal returns (BulletinBoard board) {
        board = newBoard(DSC);
        initialize(board, exampleConfig(strategy), exampleParties(), 2);
    }

    function keyInputs() internal pure returns (PublishedKeys memory keys, KeyPayloads memory payloads) {
        keys = PublishedKeys(blob(1, "ek"), blob(3, "evk"), blob(1, "crs"), new BlobRef[](3), keccak256("transcript"));
        payloads = KeyPayloads("ek", "crs", new bytes[](3));
        for (uint256 i; i < 3; ++i) {
            payloads.vks[i] = abi.encode(i);
            keys.vks[i] = blob(1, payloads.vks[i]);
        }
    }

    function publish(BulletinBoard board) internal {
        (PublishedKeys memory keys, KeyPayloads memory payloads) = keyInputs();
        vm.prank(OPERATOR);
        board.publishKeys(keys, payloads);
    }

    /// @notice [SM-01] Threshold is bounded below and by the frozen party count.
    function test_initializeThresholdBounds() public {
        vm.skip(true); // pending #26
        BulletinBoard board = newBoard(DSC);
        vm.expectRevert(IBulletinBoard.InvalidParties.selector);
        initialize(board, exampleConfig(1), exampleParties(), 1);
        vm.expectRevert(IBulletinBoard.InvalidParties.selector);
        initialize(board, exampleConfig(1), exampleParties(), 4);
        initialize(board, exampleConfig(1), exampleParties(), 3);
        (, uint8 t) = board.keyHolders();
        assertEq(t, 3);
    }

    /// @notice [TD-02] Only insecure-dev/v1 can lower the quorum to one, and no quorum can be zero.
    function test_initializeVerifierQuorum() public {
        vm.skip(true); // pending #26
        BulletinBoard board = newBoard(DSC);
        ElectionConfig memory config = exampleConfig(1);
        config.verifierPolicy.q = 0;
        vm.expectRevert(IBulletinBoard.InvalidVerifiers.selector);
        initialize(board, config, exampleParties(), 2);
        config.verifierPolicy.q = 1;
        vm.expectRevert(IBulletinBoard.InvalidVerifiers.selector);
        initialize(board, config, exampleParties(), 2);
        config.backendId = "insecure-dev/v1";
        config.verifierPolicy.q = 0;
        vm.expectRevert(IBulletinBoard.InvalidVerifiers.selector);
        initialize(board, config, exampleParties(), 2);
        config.verifierPolicy.q = 1;
        initialize(board, config, exampleParties(), 2);
        assertEq(board.configuration().verifierPolicy.q, 1);
    }

    /// @notice [SM-16] [TD-03] Initializing with the operator in the verifier set fails.
    function test_initializeRejectsOperatorAsVerifier() public {
        vm.skip(true); // pending #26
        BulletinBoard board = newBoard(DSC);
        ElectionConfig memory config = exampleConfig(1);
        config.verifierPolicy.verifiers[1] = OPERATOR;
        vm.expectRevert(IBulletinBoard.InvalidVerifiers.selector);
        initialize(board, config, exampleParties(), 2);
    }

    /// @notice [BT-01] The deploying DSC commits the frozen groups, including the ballot type and parameters.
    function test_initializeFreezesAndEmitsConfiguration() public {
        vm.skip(true); // pending #26
        BulletinBoard board = newBoard(DSC);
        ElectionConfig memory config = exampleConfig(1);
        Party[] memory parties = exampleParties();
        Eligibility memory data = exampleEligibility(1);
        assertEq(uint8(board.phase()), uint8(IBulletinBoard.Phase.Uninitialized));

        vm.expectEmit(false, false, false, true, address(board));
        emit IBulletinBoard.ConfigurationInitialized(config, parties, 2, data, configPayloads(1));
        initialize(board, config, parties, 2);

        assertEq(uint8(board.phase()), uint8(IBulletinBoard.Phase.Locked));
        assertEq(board.ballotTypeId(), config.ballotTypeId);
        assertEq(board.paramsHash(), config.ballotParams.hash);
        assertEq(abi.encode(board.configuration()), abi.encode(config));
        assertEq(abi.encode(board.eligibility()), abi.encode(data));
        (Party[] memory storedParties, uint8 t) = board.keyHolders();
        assertEq(abi.encode(storedParties), abi.encode(parties));
        assertEq(t, 2);

        vm.expectRevert(IBulletinBoard.AlreadyInitialized.selector);
        initialize(board, config, parties, 2);
    }

    /// @notice Contracts Design §2.3 and §6. Only the deployer named by the configuration can initialize.
    function test_initializeRequiresTheDeployingDsc() public {
        vm.skip(true); // pending #26
        BulletinBoard board = newBoard(DSC);
        ElectionConfig memory config = exampleConfig(1);
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        vm.prank(OUTSIDER);
        board.initialize(config, exampleParties(), 2, exampleEligibility(1), configPayloads(1));

        config.dsc = OUTSIDER;
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        initialize(board, config, exampleParties(), 2);
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        vm.prank(DSC);
        board.initialize(config, exampleParties(), 2, exampleEligibility(1), configPayloads(1));

        config.dsc = DSC;
        initialize(board, config, exampleParties(), 2);
    }

    /// @notice Contracts Design §2.1 and key generation §1. Core is last and authority leaves are unique and nonzero.
    function test_initializeChecksOrderedPartyList() public {
        vm.skip(true); // pending #26
        BulletinBoard board = newBoard(DSC);
        ElectionConfig memory config = exampleConfig(1);
        Party[] memory parties = exampleParties();
        parties[2].leaf = bytes32(uint256(3));
        vm.expectRevert(IBulletinBoard.InvalidParties.selector);
        initialize(board, config, parties, 2);

        parties = exampleParties();
        parties[2].credential = abi.encodePacked(OUTSIDER);
        vm.expectRevert(IBulletinBoard.InvalidParties.selector);
        initialize(board, config, parties, 2);

        parties = exampleParties();
        parties[0].leaf = 0;
        vm.expectRevert(IBulletinBoard.InvalidParties.selector);
        initialize(board, config, parties, 2);

        parties[0].leaf = OTHER_AUTHORITY;
        vm.expectRevert(IBulletinBoard.InvalidParties.selector);
        initialize(board, config, parties, 2);
    }

    /// @notice [DF-07] The deployed contract matches each shared configuration hash vector.
    function test_configHashMatchesSharedVectors() public {
        vm.skip(true); // pending #26
        uint256 n = count("config_hash");
        for (uint256 i; i < n; ++i) {
            string memory c = caseKey("config_hash", i);
            ElectionConfig memory config = readConfig(string.concat(c, ".config"));
            Party[] memory parties = readParties(string.concat(c, ".parties"));
            uint8 t = uint8(json.readUint(string.concat(c, ".t")));
            bytes memory params = json.readBytes(string.concat(c, ".ballot_params_data"));
            BulletinBoard board = newBoard(config.dsc);
            vm.prank(config.dsc);
            board.initialize(
                config, parties, t, exampleEligibility(1), ConfigurationPayloads(params, "leaves", "registrations")
            );
            assertEq(board.configHash(), json.readBytes32(string.concat(c, ".hash")), c);
            assertEq(board.configHash(), keccak256(abi.encode("rayshomar/config/v1", config, parties, t)), c);
        }
    }

    /// @notice [SM-32] [DF-05] Authorized DKG messages retain their sender indices and calldata payloads.
    function test_dkgRecordsAuthorityAndCoreMessages() public {
        vm.skip(true); // pending #26
        BulletinBoard board = locked(1);
        BlobRef memory data = blob(1, "authority message");
        vm.expectEmit(true, true, false, true, address(board));
        emit IBulletinBoard.DkgMessagePosted(0, OTHER_AUTHORITY, DkgRecord(1, 2, BROADCAST, data), "authority message");
        vm.prank(SAC);
        board.postDkgMessage(OTHER_AUTHORITY, 1, BROADCAST, data, "authority message");
        (DkgRecord memory first, bytes memory inlineBytes) = board.dkgMessage(0);
        assertEq(first.from, 2);
        assertEq(first.data.hash, keccak256("authority message"));
        assertEq(inlineBytes.length, 0);

        vm.prank(OPERATOR);
        board.postDkgMessage(0, 2, 1, blob(1, "core message"), "core message");
        (DkgRecord memory second,) = board.dkgMessage(1);
        assertEq(second.from, 3);
        assertEq(second.to, 1);
        assertEq(second.round, 2);
        assertEq(board.partyIndex(OTHER_AUTHORITY), 2);
        assertEq(board.partyIndex(0), 3);
        assertEq(board.dkgMessageCount(), 2);
    }

    /// @notice [SM-32] The SAC and operator routes accept disjoint sender leaves.
    function test_dkgRejectsUnauthorizedSender() public {
        vm.skip(true); // pending #26
        BulletinBoard board = locked(1);
        expectDkgRevert(board, SAC, bytes32(uint256(99)), 1, IBulletinBoard.Unauthorized.selector);
        expectDkgRevert(board, SAC, 0, 1, IBulletinBoard.Unauthorized.selector);
        expectDkgRevert(board, OPERATOR, AUTHORITY, 1, IBulletinBoard.Unauthorized.selector);
        expectDkgRevert(board, OUTSIDER, AUTHORITY, 1, IBulletinBoard.Unauthorized.selector);
        assertEq(board.dkgMessageCount(), 0);
    }

    /// @notice Key generation §4 and Contracts Design §2.2. Only Locked accepts messages with valid recipients.
    function test_dkgRejectsInvalidRecipientAndPhase() public {
        vm.skip(true); // pending #26
        BulletinBoard board = locked(1);
        expectDkgRevert(board, SAC, AUTHORITY, 0, IBulletinBoard.InvalidRecipient.selector);
        expectDkgRevert(board, SAC, AUTHORITY, 4, IBulletinBoard.InvalidRecipient.selector);
        publish(board);
        vm.prank(OPERATOR);
        board.unlock();
        expectDkgRevert(board, SAC, AUTHORITY, 1, IBulletinBoard.InvalidPhase.selector);
    }

    function expectDkgRevert(BulletinBoard board, address sender, bytes32 leaf, uint16 to, bytes4 errorSelector)
        internal
    {
        vm.expectRevert(errorSelector);
        vm.prank(sender);
        board.postDkgMessage(leaf, 1, to, blob(1, "message"), "message");
    }

    /// @notice [DF-05] Inline transcript payloads must match their size and hash under either inline strategy.
    function test_dkgValidatesInlineBytesAndStoresStoragePayload() public {
        vm.skip(true); // pending #26
        for (uint8 strategy = 1; strategy <= 2; ++strategy) {
            BulletinBoard board = locked(strategy);
            BlobRef memory data = blob(strategy, "message");
            vm.expectRevert(IBulletinBoard.InvalidBlob.selector);
            vm.prank(SAC);
            board.postDkgMessage(AUTHORITY, 1, 3, data, "mismatch");
            vm.expectRevert(IBulletinBoard.InvalidBlob.selector);
            vm.prank(SAC);
            board.postDkgMessage(AUTHORITY, 1, 3, data, "MESSAGE");
            vm.prank(SAC);
            board.postDkgMessage(AUTHORITY, 1, 3, data, "message");
            (DkgRecord memory record, bytes memory payload) = board.dkgMessage(0);
            assertEq(record.data.hash, keccak256("message"));
            if (strategy == 2) assertEq(payload, "message");
            else assertEq(payload.length, 0);
        }
    }

    /// @notice Data formats §4. Off-chain messages store a reference and require empty inline bytes.
    function test_dkgOffchainReference() public {
        vm.skip(true); // pending #26
        BulletinBoard board = locked(3);
        BlobRef memory data = blob(3, "remote message");
        vm.expectRevert(IBulletinBoard.InvalidBlob.selector);
        vm.prank(SAC);
        board.postDkgMessage(AUTHORITY, 1, BROADCAST, data, "remote message");
        vm.prank(SAC);
        board.postDkgMessage(AUTHORITY, 1, BROADCAST, data, "");
        (DkgRecord memory record, bytes memory payload) = board.dkgMessage(0);
        assertEq(abi.encode(record.data), abi.encode(data));
        assertEq(payload.length, 0);
    }

    /// @notice Contracts Design §2.1–2.3 and data formats §4. Operator-only publication in Locked, with off-chain EvK.
    function test_publishKeysChecksPolicyAndEmitsReferences() public {
        vm.skip(true); // pending #26
        BulletinBoard board = locked(1);
        (PublishedKeys memory keys, KeyPayloads memory payloads) = keyInputs();

        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        vm.prank(OUTSIDER);
        board.publishKeys(keys, payloads);

        keys.evk = blob(1, "evk");
        vm.expectRevert(IBulletinBoard.InvalidBlob.selector);
        vm.prank(OPERATOR);
        board.publishKeys(keys, payloads);

        keys.evk = blob(3, "evk");
        keys.vks = new BlobRef[](2);
        vm.expectRevert(IBulletinBoard.InvalidVerificationKeyCount.selector);
        vm.prank(OPERATOR);
        board.publishKeys(keys, payloads);

        (keys, payloads) = keyInputs();
        vm.expectEmit(false, false, false, true, address(board));
        emit IBulletinBoard.KeysPublished(keys, payloads);
        vm.prank(OPERATOR);
        board.publishKeys(keys, payloads);
        (PublishedKeys memory stored, bool published) = board.publishedKeys();
        assertTrue(published);
        assertEq(abi.encode(stored), abi.encode(keys));
        assertEq(uint8(board.phase()), uint8(IBulletinBoard.Phase.Locked));

        vm.expectRevert(IBulletinBoard.KeysAlreadyPublished.selector);
        publish(board);
        vm.prank(OPERATOR);
        board.unlock();
        vm.expectRevert(IBulletinBoard.InvalidPhase.selector);
        publish(board);
    }

    /// @notice [DF-07] Contracts Design §2.2. Unlock requires operator and published keys and preserves configHash.
    function test_unlockRequiresKeysAndEmitsTransition() public {
        vm.skip(true); // pending #26
        BulletinBoard board = locked(1);
        bytes32 before = board.configHash();
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        vm.prank(OUTSIDER);
        board.unlock();
        vm.expectRevert(IBulletinBoard.KeysMissing.selector);
        vm.prank(OPERATOR);
        board.unlock();
        publish(board);
        assertEq(board.configHash(), before);
        expectTransition(board, IBulletinBoard.Phase.Locked, IBulletinBoard.Phase.Open);
        vm.prank(OPERATOR);
        board.unlock();
        assertEq(uint8(board.phase()), uint8(IBulletinBoard.Phase.Open));
        assertEq(board.configHash(), before);
        vm.expectRevert(IBulletinBoard.InvalidPhase.selector);
        vm.prank(OPERATOR);
        board.unlock();
        vm.expectRevert(IBulletinBoard.InvalidPhase.selector);
        vm.prank(OPERATOR);
        board.abort("dkg_aborted", blob(1, "evidence"), "evidence");
    }

    /// @notice [DF-07] Contracts Design §2.2. A Locked abort records blame and never reopens the attempt.
    function test_abortRecordsFailureAndIsTerminal() public {
        vm.skip(true); // pending #26
        BulletinBoard board = locked(1);
        bytes32 before = board.configHash();
        BlobRef memory blame = blob(1, "evidence");
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        vm.prank(OUTSIDER);
        board.abort("dkg_aborted", blame, "evidence");
        vm.expectEmit(true, true, false, true, address(board));
        emit IBulletinBoard.PhaseChanged(
            IBulletinBoard.Phase.Locked, IBulletinBoard.Phase.Failed, "dkg_aborted", blame, "evidence"
        );
        vm.prank(OPERATOR);
        board.abort("dkg_aborted", blame, "evidence");
        assertEq(uint8(board.phase()), uint8(IBulletinBoard.Phase.Failed));
        assertEq(board.configHash(), before);
        (string memory reason, BlobRef memory stored, bytes memory payload) = board.abortInfo();
        assertEq(reason, "dkg_aborted");
        assertEq(abi.encode(stored), abi.encode(blame));
        assertEq(payload.length, 0);
        expectTerminal(board);
    }

    /// @notice [DF-07] Contracts Design §2.2. Only the operator may cancel from Locked or Open before end.
    function test_cancelFromLockedAndOpen() public {
        vm.skip(true); // pending #26
        BulletinBoard first = locked(1);
        vm.expectRevert(IBulletinBoard.Unauthorized.selector);
        vm.prank(OUTSIDER);
        first.cancel();
        assertCancellation(first, IBulletinBoard.Phase.Locked);

        BulletinBoard second = locked(1);
        publish(second);
        vm.prank(OPERATOR);
        second.unlock();
        vm.warp(END - 1);
        assertCancellation(second, IBulletinBoard.Phase.Open);
    }

    /// @notice Contracts Design §2.2 and BA-15. Cancellation is forbidden at and after the voting end.
    function test_cancelRejectsVotingEnd() public {
        vm.skip(true); // pending #26
        BulletinBoard first = locked(1);
        BulletinBoard second = locked(1);
        publish(second);
        vm.prank(OPERATOR);
        second.unlock();
        vm.warp(END);
        vm.expectRevert(IBulletinBoard.VotingEnded.selector);
        vm.prank(OPERATOR);
        first.cancel();
        vm.warp(END + 1);
        vm.expectRevert(IBulletinBoard.VotingEnded.selector);
        vm.prank(OPERATOR);
        second.cancel();
    }

    function expectTransition(BulletinBoard board, IBulletinBoard.Phase from, IBulletinBoard.Phase to) internal {
        vm.expectEmit(true, true, false, true, address(board));
        emit IBulletinBoard.PhaseChanged(from, to, "", BlobRef(0, 0, 0, ""), "");
    }

    function assertCancellation(BulletinBoard board, IBulletinBoard.Phase from) internal {
        bytes32 before = board.configHash();
        expectTransition(board, from, IBulletinBoard.Phase.Cancelled);
        vm.prank(OPERATOR);
        board.cancel();
        assertEq(uint8(board.phase()), uint8(IBulletinBoard.Phase.Cancelled));
        assertEq(board.configHash(), before);
        expectTerminal(board);
    }

    function expectTerminal(BulletinBoard board) internal {
        vm.expectRevert(IBulletinBoard.InvalidPhase.selector);
        vm.prank(OPERATOR);
        board.unlock();
        vm.expectRevert(IBulletinBoard.InvalidPhase.selector);
        vm.prank(OPERATOR);
        board.cancel();
        vm.expectRevert(IBulletinBoard.InvalidPhase.selector);
        vm.prank(OPERATOR);
        board.abort("dkg_aborted", blob(1, "evidence"), "evidence");
    }
}
