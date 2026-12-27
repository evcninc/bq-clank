// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

// Deploy set for the BQ CLANK dual-PQ gate. This file exists so Hardhat
// compiles the SLH-DSA verifier from solidity-pqc alongside the local
// contracts (it is deployed as-is; BQ does not modify it):
//   1. Keccak-f[1600] helper runtime (solidity-pqc helpers/f1600_170.hex)
//   2. BQMLDSA65Kernel(helper)
//   3. BQMLDSA65Verifier(kernel)
//   4. SLHDSASHA2128sVerifier()
//   5. BQRegistry()
//   6. BQClankerLauncher(mlVerifier, slhVerifier, registry, factory, ...)
//   7. registry.setLauncher(launcher)
import {SLHDSASHA2128sVerifier} from "solidity-pqc/src/slhdsa/SLHDSASHA2128sVerifier.sol";
