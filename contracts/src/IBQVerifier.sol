// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @title IBQVerifier — ERC-7913 post-quantum signature verifier interface
/// @notice The surface BQ CLANK needs from each of its two verifiers:
///         ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205).
/// @dev    Matches solidity-pqc's IPQVerifier: `register` turns a public key
///         in its standard encoding into the `key` bytes `verify` takes, and
///         `verify` returns its own selector (0x024ad318) for a valid
///         signature, anything else (conventionally 0xffffffff) otherwise.
///         Neither verifier binds chain id, contract, or nonce — the caller
///         puts all of that in `digest`.
interface IBQVerifier {
    /// @param publicKey the public key in the encoding of its standard
    /// @return key the bytes the caller stores and passes to `verify`
    function register(bytes calldata publicKey) external returns (bytes memory key);

    /// @param key key bytes returned by `register`
    /// @param digest the 32-byte digest that was signed
    /// @param signature signature in the encoding of its standard
    /// @return the ERC-7913 selector (0x024ad318) on success
    function verify(bytes calldata key, bytes32 digest, bytes calldata signature) external view returns (bytes4);
}
