// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {SSTORE2} from "solidity-pqc/lib/sstore2/contracts/SSTORE2.sol";
import {KEY_BYTES65, KEY_POLYS65, POLY_BYTES65} from "solidity-pqc/src/mldsa/ZKNOX_dilithium65_core_packed.sol";
import {f1600Fast170} from "solidity-pqc/src/mldsa/ZKNOX_shake_fast.sol";
import {shake256AnyCompact} from "solidity-pqc/src/mldsa/ZKNOX_shake_compact.sol";
import {nttFw} from "solidity-pqc/src/mldsa/ZKNOX_NTT_dilithium.sol";
import {compact, q} from "solidity-pqc/src/mldsa/ZKNOX_dilithium_utils.sol";
import {IBQVerifier} from "./IBQVerifier.sol";
import {BQMLDSA65Kernel} from "./BQMLDSA65Kernel.sol";

/// @title BQMLDSA65Verifier — ML-DSA-65 register/verify wrapper for BQ CLANK
/// @notice ERC-7913 verifier for ML-DSA-65 (FIPS 204, k = 6, l = 5):
///         `register` takes the standard 1,952-byte public key, expands it
///         on chain exactly as solidity-pqc's MLDSA44Verifier does for
///         ML-DSA-44 (ExpandA, NTT(t1 * 2^13), tr), and stores the expanded
///         38,112-byte key as contract code. `verify` only accepts key
///         handles `register` created, so the expanded key behind a handle
///         is always the expansion of a real standard public key — never an
///         attacker-supplied blob of the right shape.
/// @dev    The expanded ML-DSA-65 key (38,112 bytes) exceeds the EIP-170
///         contract size limit (24,576 bytes), so it is stored as TWO
///         SSTORE2 pointers split on a polynomial boundary (18 polynomials
///         each, tr in the second half). The returned `key` is the 40-byte
///         pointer pair, and `verify` requires that exact pair to have been
///         registered together: halves from different registrations cannot
///         be mixed into a synthetic key.
///         Verification itself runs in BQMLDSA65Kernel (solidity-pqc
///         0.1.0's ML-DSA-65 packed core plus its SHAKE256 helper), split
///         into its own contract the same way MLDSA44Verifier wraps the
///         ZKNOX_dilithium kernel — together they exceed EIP-170. That
///         code is unaudited research code, and so is this wrapper. The
///         Keccak-f[1600] helper is bound by code hash (the same runtime
///         ZKNOX_dilithium pins), checked in the constructor and on every
///         register/verify, so whoever deploys cannot substitute what
///         SHAKE256 means.
///         The 32-byte digest is the message, with an empty context
///         (M' = 0x00 || 0x00 || digest), matching IBQVerifier and the
///         backend signer in api/seal.js (noble post-quantum ml_dsa65).
contract BQMLDSA65Verifier is IBQVerifier {
    /// @notice Standard ML-DSA-65 public key length (rho || t1).
    uint256 public constant PUBLIC_KEY_BYTES = 1952;
    /// @notice Standard ML-DSA-65 signature length (c~ 48 || z 3200 || h 61).
    uint256 public constant SIGNATURE_BYTES = 3309;
    /// @notice Expanded key bytes in the first SSTORE2 chunk (18 polynomials).
    uint256 public constant CHUNK_BYTES = 19008; // 18 * POLY_BYTES65 (1056)

    /// @notice keccak256 of the expected Keccak-f[1600] helper runtime
    ///         (solidity-pqc helpers/f1600_170.hex), the same binding
    ///         ZKNOX_dilithium uses for ML-DSA-44.
    bytes32 internal constant F1600_CODEHASH = 0xc81c32521076a8d972e911488f29316721043e88b33e02914caae8432b89c20b;

    /// @notice The ML-DSA-65 verification kernel this wrapper feeds.
    BQMLDSA65Kernel public immutable kernel;
    /// @notice The bound Keccak-f[1600] helper contract (the kernel's).
    address public immutable f1600Helper;

    /// @notice keccak256 of the standard public key behind a registered
    ///         pointer pair, keyed by keccak256(abi.encodePacked(p1, p2)).
    ///         Zero for pairs `register` did not create together.
    mapping(bytes32 => bytes32) public publicKeyHashOfPair;

    event Registered(address indexed pointer1, address indexed pointer2, bytes32 publicKeyHash);

    error BadPublicKeyLength();
    error BadHelper();
    error ZeroAddress();

    constructor(BQMLDSA65Kernel kernel_) {
        if (address(kernel_) == address(0)) revert ZeroAddress();
        address helper = kernel_.f1600Helper();
        if (helper.codehash != F1600_CODEHASH) revert BadHelper();
        kernel = kernel_;
        f1600Helper = helper;
    }

    /// @notice Whether this exact pointer pair was registered together.
    function isRegisteredPair(address pointer1, address pointer2) external view returns (bool) {
        return publicKeyHashOfPair[keccak256(abi.encodePacked(pointer1, pointer2))] != bytes32(0);
    }

    /// @notice Expands a FIPS 204 ML-DSA-65 public key (rho || t1, 1,952
    ///         bytes) and stores the expanded key as two code chunks.
    /// @return key the 40-byte pointer pair to pass to `verify`
    /// @dev    Anyone may register their own key; registration is expensive
    ///         (ExpandA + ~38 KB of code deposit) and paid by the caller.
    ///         BQClankerLauncher registers the protocol key once in its
    ///         constructor and stores the returned pair immutably in
    ///         practice (mlKey), so third-party registrations cannot affect
    ///         which key the launcher verifies against.
    function register(bytes calldata publicKey) external returns (bytes memory key) {
        if (publicKey.length != PUBLIC_KEY_BYTES) revert BadPublicKeyLength();
        address helper = f1600Helper;
        if (helper.codehash != F1600_CODEHASH) revert BadHelper();

        bytes memory expanded = new bytes(KEY_BYTES65);
        uint256 base;
        assembly ("memory-safe") {
            base := add(expanded, 32)
        }

        // A[r][s] = RejNTTPoly(rho || s || r), r < k = 6, s < l = 5,
        // at polynomial 5r + s (the layout dilithiumCore2Packed65 reads).
        bytes32 rho = bytes32(publicKey[0:32]);
        for (uint256 f = 0; f < 30; f++) {
            uint256 dst = base + f * POLY_BYTES65;
            assembly ("memory-safe") {
                mstore(dst, 32)
            }
            _rejNttPoly(rho, f % 5, f / 5, dst + 32, helper);
        }

        // t1[i] at polynomial 30 + i, as NTT(t1[i] * 2^13)
        uint256[] memory t = new uint256[](256);
        for (uint256 i = 0; i < 6; i++) {
            assembly ("memory-safe") {
                // SimpleBitUnpack, 10 bits per coefficient: four coefficients
                // in five bytes, little-endian. t1 < 2^10, so t1 * 2^13 < q.
                let src := add(publicKey.offset, add(32, mul(i, 320)))
                let out := add(t, 32)
                for { let g := 0 } lt(g, 64) { g := add(g, 1) } {
                    let w := calldataload(add(src, mul(g, 5)))
                    let v := or(
                        or(byte(0, w), shl(8, byte(1, w))),
                        or(or(shl(16, byte(2, w)), shl(24, byte(3, w))), shl(32, byte(4, w)))
                    )
                    mstore(out, shl(13, and(v, 0x3ff)))
                    mstore(add(out, 32), shl(13, and(shr(10, v), 0x3ff)))
                    mstore(add(out, 64), shl(13, and(shr(20, v), 0x3ff)))
                    mstore(add(out, 96), shl(13, shr(30, v)))
                    out := add(out, 128)
                }
            }
            uint256[] memory packed = compact(nttFw(t));
            uint256 dst = base + (30 + i) * POLY_BYTES65;
            assembly ("memory-safe") {
                mstore(dst, 32)
                mcopy(add(dst, 32), add(packed, 32), 1024)
            }
        }

        // tr = SHAKE256(pk, 64), stored as [64][64 bytes] after the polys.
        bytes memory tr = shake256AnyCompact(publicKey, 64, helper);
        assembly ("memory-safe") {
            let dst := add(base, mul(KEY_POLYS65, POLY_BYTES65))
            mstore(dst, 64)
            mcopy(add(dst, 32), add(tr, 32), 64)
        }

        address pointer1 = SSTORE2.write(_slice(expanded, 0, CHUNK_BYTES));
        address pointer2 = SSTORE2.write(_slice(expanded, CHUNK_BYTES, KEY_BYTES65 - CHUNK_BYTES));
        bytes32 publicKeyHash = keccak256(publicKey);
        publicKeyHashOfPair[keccak256(abi.encodePacked(pointer1, pointer2))] = publicKeyHash;
        emit Registered(pointer1, pointer2, publicKeyHash);
        return abi.encodePacked(pointer1, pointer2);
    }

    /// @inheritdoc IBQVerifier
    /// @dev Returns 0xffffffff (never reverts) for a malformed key handle,
    ///      an unregistered/mixed pointer pair, a wrong-length signature,
    ///      or an invalid signature. Reverts only if the bound SHAKE helper
    ///      code hash changed, which means the deployment itself is broken.
    function verify(bytes calldata key, bytes32 digest, bytes calldata signature)
        external
        view
        override
        returns (bytes4)
    {
        if (key.length != 40 || signature.length != SIGNATURE_BYTES) return bytes4(0xffffffff);
        address pointer1 = address(bytes20(key[0:20]));
        address pointer2 = address(bytes20(key[20:40]));
        if (publicKeyHashOfPair[keccak256(abi.encodePacked(pointer1, pointer2))] == bytes32(0)) {
            return bytes4(0xffffffff);
        }
        // Defense in depth: the chunks behind a registered pair must still
        // be exactly the SSTORE2 code register wrote (STOP byte + chunk).
        if (pointer1.code.length != CHUNK_BYTES + 1 || pointer2.code.length != KEY_BYTES65 - CHUNK_BYTES + 1) {
            return bytes4(0xffffffff);
        }
        if (f1600Helper.codehash != F1600_CODEHASH) revert BadHelper();

        // Build the kernel calldata in one pass: the expanded key goes from
        // the two registered code chunks straight into its argument slot
        // (the MLDSA44Verifier pattern, with two extcodecopy chunks).
        address k = address(kernel);
        bytes4 selector = BQMLDSA65Kernel.verifyExpanded.selector;
        assembly {
            let p := mload(0x40)
            mstore(p, selector)
            let args := add(p, 4)
            // expandedKey: head word 0, length + data at 0x60
            mstore(args, 0x60)
            mstore(add(args, 0x20), digest)
            mstore(add(args, 0x60), KEY_BYTES65)
            extcodecopy(pointer1, add(args, 0x80), 1, CHUNK_BYTES)
            extcodecopy(pointer2, add(add(args, 0x80), CHUNK_BYTES), 1, sub(KEY_BYTES65, CHUNK_BYTES))
            let o := add(0x80, KEY_BYTES65)
            mstore(add(args, 0x40), o)
            let dst := add(args, o)
            mstore(dst, signature.length)
            mstore(add(add(dst, 0x20), and(signature.length, not(31))), 0)
            calldatacopy(add(dst, 0x20), signature.offset, signature.length)
            o := add(add(o, 0x20), and(add(signature.length, 31), not(31)))
            if iszero(staticcall(gas(), k, p, add(o, 4), 0, 0x20)) {
                returndatacopy(p, 0, returndatasize())
                revert(p, returndatasize())
            }
            if iszero(eq(returndatasize(), 0x20)) { revert(0, 0) }
            return(0, 0x20)
        }
    }

    function _slice(bytes memory data, uint256 start, uint256 length) private pure returns (bytes memory out) {
        out = new bytes(length);
        assembly ("memory-safe") {
            mcopy(add(out, 32), add(add(data, 32), start), length)
        }
    }

    /// @dev FIPS 204 Alg. 30: SHAKE128(rho || s || r), three bytes at a time,
    ///      the 23-bit values below q kept until there are 256. Coefficient i
    ///      goes to field i mod 8 of word i / 8 at `dst` (the verifier's
    ///      packed layout; the words must be zero on entry).
    ///      Same construction as solidity-pqc's MLDSA44Verifier (MIT).
    function _rejNttPoly(bytes32 rho, uint256 s, uint256 r, uint256 dst, address helper) private view {
        uint256[25] memory st;
        assembly ("memory-safe") {
            // lanes are little-endian: lane j of the seed is its bytes 8j..8j+7 reversed
            function bswap64(x) -> y {
                y := or(shl(8, and(x, 0x00ff00ff00ff00ff)), and(shr(8, x), 0x00ff00ff00ff00ff))
                y := or(shl(16, and(y, 0x0000ffff0000ffff)), and(shr(16, y), 0x0000ffff0000ffff))
                y := or(shl(32, and(y, 0xffffffff)), shr(32, y))
            }
            for { let j := 0 } lt(j, 4) { j := add(j, 1) } {
                mstore(add(st, shl(5, j)), bswap64(and(shr(sub(192, shl(6, j)), rho), 0xffffffffffffffff)))
            }
            // bytes 32, 33 = s, r; SHAKE padding 0x1f at byte 34, 0x80 at byte 167 (rate 168)
            mstore(add(st, 0x80), or(or(s, shl(8, r)), shl(16, 0x1f)))
            mstore(add(st, 0x280), shl(63, 1))
        }
        uint256 n;
        while (n < 256) {
            f1600Fast170(st, helper);
            assembly ("memory-safe") {
                // 21 lanes = 168 bytes = 56 candidates, none split across blocks
                let acc := 0
                let bits := 0
                for { let j := 0 } and(lt(j, 21), lt(n, 256)) { j := add(j, 1) } {
                    acc := or(acc, shl(bits, mload(add(st, shl(5, j)))))
                    bits := add(bits, 64)
                    for {} and(gt(bits, 23), lt(n, 256)) {} {
                        let c := and(acc, 0x7fffff)
                        acc := shr(24, acc)
                        bits := sub(bits, 24)
                        if lt(c, q) {
                            let p := add(dst, shl(5, shr(3, n)))
                            mstore(p, or(mload(p), shl(shl(5, and(n, 7)), c)))
                            n := add(n, 1)
                        }
                    }
                }
            }
        }
    }
}
