// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {
    KEY_BYTES65,
    KEY_POLYS65,
    POLY_BYTES65,
    checkPubKeyCalldata65,
    dilithiumCore1PackedCalldata65,
    dilithiumCore2Calldata65
} from "solidity-pqc/src/mldsa/ZKNOX_dilithium65_core_packed.sol";
import {shake256AnyCompact, sampleInBallCompactTau} from "solidity-pqc/src/mldsa/ZKNOX_shake_compact.sol";
import {IBQVerifier} from "./IBQVerifier.sol";

/// @title BQMLDSA65Kernel — ML-DSA-65 verification kernel for BQ CLANK
/// @notice The ML-DSA-65 (FIPS 204, k = 6, l = 5) analogue of solidity-pqc's
///         ZKNOX_dilithium kernel for ML-DSA-44: stateless verification over
///         the EXPANDED public key (38,112 bytes) passed in calldata, using
///         solidity-pqc 0.1.0's packed ML-DSA-65 core.
/// @dev    WARNING, same as the ML-DSA-44 kernel: this contract only checks
///         the expanded key's SHAPE (exact length + length words). A
///         malformed expanded blob of the right shape can verify forgeries,
///         so never trust a bare `verifyExpanded` result for a key you did
///         not expand yourself from a standard public key. BQMLDSA65Verifier
///         is the safe entry point: it expands the standard 1,952-byte
///         public key on chain at `register` time, stores it as code, and
///         only ever feeds this kernel that registered expansion.
///         The Keccak-f[1600] SHAKE helper is bound by code hash (the same
///         runtime ZKNOX_dilithium pins), checked in the constructor and on
///         every verification. Unaudited research code.
contract BQMLDSA65Kernel {
    /// @notice Standard ML-DSA-65 signature length (c~ 48 || z 3200 || h 61).
    uint256 public constant SIGNATURE_BYTES = 3309;

    /// @notice keccak256 of the expected Keccak-f[1600] helper runtime
    ///         (solidity-pqc helpers/f1600_170.hex).
    bytes32 internal constant F1600_CODEHASH = 0xc81c32521076a8d972e911488f29316721043e88b33e02914caae8432b89c20b;

    /// @notice The bound Keccak-f[1600] helper contract.
    address public immutable f1600Helper;

    error BadHelper();

    constructor(address helper) {
        if (helper.codehash != F1600_CODEHASH) revert BadHelper();
        f1600Helper = helper;
    }

    /// @notice Verify an ML-DSA-65 signature over a 32-byte digest (empty
    ///         context, M' = 0x00 || 0x00 || digest) under an expanded key.
    /// @param expandedKey the 38,112-byte expanded public key blob
    /// @return IBQVerifier.verify.selector (0x024ad318) if valid, else
    ///         0xffffffff. Malformed lengths/shapes return 0xffffffff rather
    ///         than reverting; only a changed helper code hash reverts.
    function verifyExpanded(bytes calldata expandedKey, bytes32 digest, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        if (signature.length != SIGNATURE_BYTES) return bytes4(0xffffffff);
        address helper = f1600Helper;
        if (helper.codehash != F1600_CODEHASH) revert BadHelper();
        if (!checkPubKeyCalldata65(expandedKey)) return bytes4(0xffffffff);

        (bool ok, uint256[][] memory zp, uint256[6] memory hintMasks) = dilithiumCore1PackedCalldata65(signature);
        if (!ok) return bytes4(0xffffffff);

        uint256[] memory c = sampleInBallCompactTau(signature[0:48], 49, helper);
        bytes memory wPrimeBytes = dilithiumCore2Calldata65(expandedKey, zp, c, hintMasks);

        // tr sits after the 36 polynomials as [64][64 bytes].
        bytes calldata tr = expandedKey[KEY_POLYS65 * POLY_BYTES65 + 32:KEY_BYTES65];
        // mu = SHAKE256(tr || 0x00 || 0x00 || digest, 64)
        // c~' = SHAKE256(mu || w1, 48), compared to the signature's c~.
        bytes memory mu = shake256AnyCompact(abi.encodePacked(tr, bytes2(0), digest), 64, helper);
        bytes memory cTildePrime = shake256AnyCompact(abi.encodePacked(mu, wPrimeBytes), 48, helper);
        return keccak256(cTildePrime) == keccak256(signature[0:48])
            ? IBQVerifier.verify.selector
            : bytes4(0xffffffff);
    }
}
