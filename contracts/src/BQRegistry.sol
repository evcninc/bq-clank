// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @title BQRegistry — BQ CLANK launch registry
/// @notice Ownerless, append-only record of every token launched through the
///         BQClankerLauncher dual post-quantum gate. The deployer may set
///         the launcher exactly once; after that nobody can change anything:
///         only the launcher can write, records can never be overwritten,
///         and there is no admin, pause, or upgrade path.
/// @dev    Because the launcher is set once, rotating keys (a new launcher)
///         means deploying a new registry alongside it.
contract BQRegistry {
    struct Record {
        address creator;
        bytes32 manifestHash;
        bytes32 digest;
        uint64 timestamp;
        uint64 keyVersion;
        bool exists;
    }

    /// @notice The account that deployed this registry; may set the launcher once.
    address public immutable deployer;
    /// @notice The only address allowed to write records. Zero until set.
    address public launcher;

    mapping(address => Record) private _records;

    event LauncherSet(address indexed launcher);
    event Recorded(
        address indexed token, address indexed creator, bytes32 manifestHash, bytes32 digest, uint64 keyVersion
    );

    error NotDeployer();
    error LauncherAlreadySet();
    error NotLauncher();
    error ZeroAddress();
    error AlreadyRecorded(address token);

    constructor() {
        deployer = msg.sender;
    }

    /// @notice One-time wiring: point the registry at its launcher.
    function setLauncher(address launcher_) external {
        if (msg.sender != deployer) revert NotDeployer();
        if (launcher != address(0)) revert LauncherAlreadySet();
        if (launcher_ == address(0)) revert ZeroAddress();
        launcher = launcher_;
        emit LauncherSet(launcher_);
    }

    /// @notice Record a launched token. Launcher only, once per token.
    function record(address token, address creator, bytes32 manifestHash, bytes32 digest, uint64 keyVersion)
        external
    {
        if (msg.sender != launcher) revert NotLauncher();
        if (token == address(0)) revert ZeroAddress();
        if (_records[token].exists) revert AlreadyRecorded(token);
        _records[token] = Record({
            creator: creator,
            manifestHash: manifestHash,
            digest: digest,
            timestamp: uint64(block.timestamp),
            keyVersion: keyVersion,
            exists: true
        });
        emit Recorded(token, creator, manifestHash, digest, keyVersion);
    }

    /// @notice The record for `token`; `exists` is false if never launched here.
    function getRecord(address token) external view returns (Record memory) {
        return _records[token];
    }
}
