// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @title MockToken — dummy token standing in for a Clanker-deployed token
/// @notice Tests pre-deploy this and pass its address as `expectedToken`, so
///         the launcher's post-call code.length check passes. (On Base the
///         real expectedToken is predicted from Clanker's CREATE2 salt.)
contract MockToken {
    string public name = "Mock Token";
    string public symbol = "MOCK";
}

/// @title MockClankerFactory — test double for the Clanker v5 factory
/// @notice Accepts any calldata/value, records the call, and can be told to
///         fail so the launcher's CallFailed path is testable.
contract MockClankerFactory {
    event CreateLaunchCalled(address caller, uint256 value, bytes data);

    uint256 public calls;
    address public lastCaller;
    uint256 public lastValue;
    bytes32 public lastCallHash;
    bool public shouldFail;

    error MockFactoryFailure();

    receive() external payable {}

    function setShouldFail(bool shouldFail_) external {
        shouldFail = shouldFail_;
    }

    fallback() external payable {
        if (shouldFail) revert MockFactoryFailure();
        calls++;
        lastCaller = msg.sender;
        lastValue = msg.value;
        lastCallHash = keccak256(msg.data);
        emit CreateLaunchCalled(msg.sender, msg.value, msg.data);
    }
}
