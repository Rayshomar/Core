// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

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
} from "./interfaces/IBulletinBoard.sol";

/// @notice Bulletin board scaffold for one election attempt.
contract BulletinBoard is IBulletinBoard {
    /// @inheritdoc IBulletinBoard
    function initialize(
        ElectionConfig calldata,
        Party[] calldata,
        uint8,
        Eligibility calldata,
        ConfigurationPayloads calldata
    ) external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function configHash() external pure override returns (bytes32) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function phase() external pure override returns (Phase) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function configuration() external pure override returns (ElectionConfig memory) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function ballotTypeId() external pure override returns (string memory) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function paramsHash() external pure override returns (bytes32) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function eligibility() external pure override returns (Eligibility memory) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function keyHolders() external pure override returns (Party[] memory, uint8) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function partyIndex(bytes32) external pure override returns (uint16) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function storedConfigurationPayloads() external pure override returns (ConfigurationPayloads memory) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function postDkgMessage(bytes32, uint16, uint16, BlobRef calldata, bytes calldata) external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function dkgMessageCount() external pure override returns (uint256) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function dkgMessage(uint256) external pure override returns (DkgRecord memory, bytes memory) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function publishKeys(PublishedKeys calldata, KeyPayloads calldata) external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function publishedKeys() external pure override returns (PublishedKeys memory, bool) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function storedKeyPayloads() external pure override returns (KeyPayloads memory) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function unlock() external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function abort(string calldata, BlobRef calldata, bytes calldata) external pure override {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function abortInfo() external pure override returns (string memory, BlobRef memory, bytes memory) {
        revert NotImplemented();
    }

    /// @inheritdoc IBulletinBoard
    function cancel() external pure override {
        revert NotImplemented();
    }
}
