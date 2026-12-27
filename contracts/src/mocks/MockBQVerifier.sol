// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IBQVerifier} from "../IBQVerifier.sol";

/// @title MockBQVerifier — test double for a post-quantum verifier
/// @notice NOT cryptography. `register` stores the public key as the key,
///         and a signature is valid iff it equals
///         abi.encodePacked(keccak256(abi.encode(key, digest))) — bound to
///         the registered key so ML and SLH mock signatures differ, but
///         forgeable by anyone who can read the key. Local tests only;
///         never deploy this as a real verifier.
contract MockBQVerifier is IBQVerifier {
    error EmptyPublicKey();

    function register(bytes calldata publicKey) external pure override returns (bytes memory key) {
        if (publicKey.length == 0) revert EmptyPublicKey();
        return publicKey;
    }

    function verify(bytes calldata key, bytes32 digest, bytes calldata signature)
        external
        pure
        override
        returns (bytes4)
    {
        bytes32 expected = keccak256(abi.encode(key, digest));
        if (signature.length == 32 && bytes32(signature) == expected) {
            return IBQVerifier.verify.selector;
        }
        return bytes4(0xffffffff);
    }
}
