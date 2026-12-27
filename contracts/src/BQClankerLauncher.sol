// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IBQVerifier} from "./IBQVerifier.sol";
import {BQRegistry} from "./BQRegistry.sol";

/// @title BQClankerLauncher — BQ CLANK dual post-quantum launch gate
/// @notice A Clanker v5 launch on Base only goes through when BOTH
///         post-quantum signatures check out over the same digest:
///         ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205).
///         One bad signature reverts the whole launch — there is no
///         single-signature fallback, no owner, and no upgrade path.
/// @dev    The digest commits to the domain, chain id, this contract,
///         creator (msg.sender), expected token, manifest hash, the exact
///         Clanker calldata, the exact ETH value, a deadline, and a
///         per-creator nonce, so a signature pair cannot be replayed on
///         another chain, contract, creator, token, or action, and cannot
///         be reused after a successful launch (nonce moves).
///         Verifiers: SLH-DSA-SHA2-128s from solidity-pqc 0.1.0, and
///         BQMLDSA65Verifier + BQMLDSA65Kernel built on its ML-DSA-65 core
///         (all unaudited research code — see README.md).
///         Key rotation = deploy a new launcher (and a new registry, since
///         BQRegistry's launcher is set once) with a bumped keyVersion.
interface IBQERC20 {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
}

contract BQClankerLauncher {
    /// @notice Domain separator baked into every signed digest.
    string public constant domain = "BQCLANK.ClankerV5.Launcher.v1";

    IBQVerifier public immutable mlVerifier;
    IBQVerifier public immutable slhVerifier;
    BQRegistry public immutable registry;
    /// @notice Clanker v5 factory (Base: 0x572e88D3cD7f23E4241EB6ceDD96667271bF09A0).
    address public immutable clankerFactory;

    /// @notice Pre-registered ML-DSA-65 key handle (40-byte pointer pair from
    ///         BQMLDSA65Verifier.register, done in its own transaction).
    bytes public mlKey;
    /// @notice Pre-registered SLH-DSA key bytes (the 32-byte public key).
    bytes public slhKey;
    /// @notice keccak256 of the standard ML-DSA-65 public key (1,952 bytes).
    bytes32 public immutable mlPublicKeyHash;
    /// @notice keccak256 of the standard SLH-DSA-SHA2-128s public key (32 bytes).
    bytes32 public immutable slhPublicKeyHash;
    /// @notice Version of the signing key pair this launcher was deployed with.
    uint64 public immutable keyVersion;

    /// @notice Next nonce per creator; part of the signed digest.
    mapping(address => uint256) public nonceOf;

    uint256 private _guard = 1;

    event Launched(address indexed creator, address indexed expectedToken, bytes32 manifestHash, bytes32 digest);
    event DevBuyForwarded(address indexed creator, address indexed token, uint256 amount);

    error ZeroAddress();
    error BadKeyHandle();
    error Expired();
    error AlreadyRecorded(address token);
    error BadMLSignature();
    error BadSLHSignature();
    error CallFailed(bytes returnData);
    error TokenNotDeployed(address token);
    error ReentrantCall();
    error DevBuyForwardFailed();

    modifier nonReentrant() {
        if (_guard != 1) revert ReentrantCall();
        _guard = 2;
        _;
        _guard = 1;
    }

    /// @param mlVerifier_ deployed ML-DSA-65 verifier (IBQVerifier surface)
    /// @param slhVerifier_ deployed SLH-DSA-SHA2-128s verifier
    /// @param registry_ deployed BQRegistry (call registry.setLauncher(this) next)
    /// @param clankerFactory_ Clanker v5 factory
    /// @param mlKey_ handle returned by mlVerifier.register(mlPublicKey),
    ///        registered in a SEPARATE transaction before deployment.
    ///        Registering inside this constructor made one ~16.25M-gas
    ///        transaction that smart-account wallets (OKX, MetaMask)
    ///        reject before broadcast; split out, every step is small.
    /// @param slhKey_ handle returned by slhVerifier.register(slhPublicKey)
    /// @param mlPublicKeyHash_ keccak256 of the standard ML-DSA-65 public key
    /// @param slhPublicKeyHash_ keccak256 of the standard SLH-DSA public key
    /// @param keyVersion_ version tag recorded with every launch
    /// @dev    A wrong handle can only make verification fail (denial of
    ///         service on this deployment) — it cannot forge a seal, since
    ///         verify still checks real signatures against the registered
    ///         expanded key. The deploy page must prove
    ///         isValidDualSignature == (true, true) before locking the
    ///         registry to this launcher.
    constructor(
        IBQVerifier mlVerifier_,
        IBQVerifier slhVerifier_,
        BQRegistry registry_,
        address clankerFactory_,
        bytes memory mlKey_,
        bytes memory slhKey_,
        bytes32 mlPublicKeyHash_,
        bytes32 slhPublicKeyHash_,
        uint64 keyVersion_
    ) {
        if (
            address(mlVerifier_) == address(0) || address(slhVerifier_) == address(0)
                || address(registry_) == address(0) || clankerFactory_ == address(0)
        ) revert ZeroAddress();
        if (mlKey_.length != 40 || slhKey_.length != 32) revert BadKeyHandle();
        if (mlPublicKeyHash_ == bytes32(0) || slhPublicKeyHash_ == bytes32(0)) revert BadKeyHandle();
        mlVerifier = mlVerifier_;
        slhVerifier = slhVerifier_;
        registry = registry_;
        clankerFactory = clankerFactory_;
        mlKey = mlKey_;
        slhKey = slhKey_;
        mlPublicKeyHash = mlPublicKeyHash_;
        slhPublicKeyHash = slhPublicKeyHash_;
        keyVersion = keyVersion_;
    }

    receive() external payable {}

    /// @notice The exact digest both post-quantum keys sign for a launch.
    /// @dev    Backend signers must reproduce this byte-for-byte:
    ///         keccak256(abi.encode(domain, chainid, launcher, creator,
    ///         expectedToken, manifestHash, keccak256(clankerCalldata),
    ///         value, deadline, nonce)).
    function digestFor(
        address creator,
        address expectedToken,
        bytes32 manifestHash,
        bytes calldata clankerCalldata,
        uint256 value,
        uint256 deadline,
        uint256 nonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                domain,
                block.chainid,
                address(this),
                creator,
                expectedToken,
                manifestHash,
                keccak256(clankerCalldata),
                value,
                deadline,
                nonce
            )
        );
    }

    /// @notice Check a signature pair against a digest without launching.
    /// @return mlValid ML-DSA-65 signature valid
    /// @return slhValid SLH-DSA-SHA2-128s signature valid
    function isValidDualSignature(bytes32 digest, bytes calldata mlSignature, bytes calldata slhSignature)
        external
        view
        returns (bool mlValid, bool slhValid)
    {
        mlValid = mlVerifier.verify(mlKey, digest, mlSignature) == IBQVerifier.verify.selector;
        slhValid = slhVerifier.verify(slhKey, digest, slhSignature) == IBQVerifier.verify.selector;
    }

    /// @notice Launch a token through Clanker v5 behind the dual PQ gate.
    /// @param expectedToken token address the Clanker calldata must deploy
    ///        (predicted off-chain from the Clanker CREATE2 salt); the call
    ///        reverts unless code exists there after the factory call
    /// @param manifestHash hash of the off-chain launch manifest
    /// @param clankerCalldata exact calldata forwarded to the Clanker factory
    /// @param deadline unix timestamp after which the signatures are stale
    /// @param mlSignature ML-DSA-65 signature over digestFor(...)
    /// @param slhSignature SLH-DSA-SHA2-128s signature over the same digest
    /// @return returnData whatever the Clanker factory returned
    /// @dev    msg.value is forwarded in full to the factory (launch fee +
    ///         dev buy) and is part of the signed digest, as is msg.sender
    ///         as creator — a relayer cannot reuse someone else's signatures.
    function launch(
        address expectedToken,
        bytes32 manifestHash,
        bytes calldata clankerCalldata,
        uint256 deadline,
        bytes calldata mlSignature,
        bytes calldata slhSignature
    ) external payable nonReentrant returns (bytes memory returnData) {
        address creator = msg.sender;
        if (block.timestamp > deadline) revert Expired();
        if (expectedToken == address(0)) revert ZeroAddress();
        if (registry.getRecord(expectedToken).exists) revert AlreadyRecorded(expectedToken);

        bytes32 digest =
            digestFor(creator, expectedToken, manifestHash, clankerCalldata, msg.value, deadline, nonceOf[creator]);

        if (mlVerifier.verify(mlKey, digest, mlSignature) != IBQVerifier.verify.selector) {
            revert BadMLSignature();
        }
        if (slhVerifier.verify(slhKey, digest, slhSignature) != IBQVerifier.verify.selector) {
            revert BadSLHSignature();
        }

        nonceOf[creator]++;

        // Clanker sends dev-buy output to the factory caller (this contract).
        // Snapshot the balance so exactly the bought amount can be forwarded
        // to the creator after the launch — never pre-existing funds.
        uint256 balanceBefore = 0;
        if (expectedToken.code.length > 0) {
            try IBQERC20(expectedToken).balanceOf(address(this)) returns (uint256 b) {
                balanceBefore = b;
            } catch {}
        }

        bool ok;
        (ok, returnData) = clankerFactory.call{value: msg.value}(clankerCalldata);
        if (!ok) revert CallFailed(returnData);
        if (expectedToken.code.length == 0) revert TokenNotDeployed(expectedToken);

        uint256 balanceAfter = IBQERC20(expectedToken).balanceOf(address(this));
        if (balanceAfter > balanceBefore) {
            uint256 bought = balanceAfter - balanceBefore;
            if (!IBQERC20(expectedToken).transfer(creator, bought)) revert DevBuyForwardFailed();
            emit DevBuyForwarded(creator, expectedToken, bought);
        }

        registry.record(expectedToken, creator, manifestHash, digest, keyVersion);
        emit Launched(creator, expectedToken, manifestHash, digest);
    }
}
