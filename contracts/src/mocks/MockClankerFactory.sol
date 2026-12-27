// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @title MockToken — dummy token standing in for a Clanker-deployed token
/// @notice Tests pre-deploy this and pass its address as `expectedToken`, so
///         the launcher's post-call code.length check passes. (On Base the
///         real expectedToken is predicted from Clanker's CREATE2 salt.)
contract MockToken {
    string public name = "Mock Token";
    string public symbol = "MOCK";
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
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
    MockToken public devBuyToken;
    uint256 public devBuyAmount;

    error MockFactoryFailure();

    receive() external payable {}

    function setShouldFail(bool shouldFail_) external {
        shouldFail = shouldFail_;
    }

    /// @notice Simulate Clanker dev buy: output goes to the factory caller.
    function setDevBuy(MockToken token_, uint256 amount_) external {
        devBuyToken = token_;
        devBuyAmount = amount_;
    }

    fallback() external payable {
        if (shouldFail) revert MockFactoryFailure();
        calls++;
        lastCaller = msg.sender;
        lastValue = msg.value;
        lastCallHash = keccak256(msg.data);
        emit CreateLaunchCalled(msg.sender, msg.value, msg.data);
        if (devBuyAmount > 0) devBuyToken.mint(msg.sender, devBuyAmount);
    }
}
