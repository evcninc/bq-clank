require("@nomicfoundation/hardhat-ethers");
module.exports = {
  solidity: {
    version: "0.8.30",
    settings: { optimizer: { enabled: true, runs: 1000000 }, viaIR: true, evmVersion: "osaka" },
  },
  paths: { sources: "./src", tests: "./test", cache: "./cache", artifacts: "./artifacts" },
  networks: {
    hardhat: {},
  },
};
