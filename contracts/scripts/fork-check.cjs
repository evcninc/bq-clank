// Base fork rehearsal: deploy the BQ contract set + register ephemeral
// test keys + verify real signatures. NO token is launched and the Clanker
// factory is never called — its address is only a launcher constructor
// argument, exactly as in the real deployment. Nothing is broadcast to
// mainnet; run with FORK_BASE=1 (see hardhat.config.cjs).
//
//   FORK_BASE=1 npx hardhat run scripts/fork-check.cjs
const fs = require("node:fs");
const path = require("node:path");
const { ethers } = require("hardhat");

const CLANKER_V5_FACTORY = "0x572e88D3cD7f23E4241EB6ceDD96667271bF09A0";

async function deploy(name, args = []) {
  const contract = await (await ethers.getContractFactory(name)).deploy(...args);
  const receipt = await contract.deploymentTransaction().wait();
  console.log(`deploy ${name}: ${receipt.gasUsed.toString()} gas @ ${await contract.getAddress()}`);
  return { contract, gas: receipt.gasUsed };
}

async function main() {
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  const { slh_dsa_sha2_128s } = await import("@noble/post-quantum/slh-dsa.js");
  const [signer] = await ethers.getSigners();
  const network = await ethers.provider.getNetwork();
  console.log("chainId:", network.chainId.toString(), "block:", await ethers.provider.getBlockNumber());

  const runtime = fs
    .readFileSync(path.join(__dirname, "../node_modules/solidity-pqc/helpers/f1600_170.hex"), "utf8")
    .trim()
    .replace(/^0x/, "");
  const init = "0x61" + (runtime.length / 2).toString(16).padStart(4, "0") + "8061000b5f395ff3" + runtime;
  const helperReceipt = await (await signer.sendTransaction({ data: init })).wait();
  console.log(`deploy f1600 helper: ${helperReceipt.gasUsed.toString()} gas @ ${helperReceipt.contractAddress}`);

  const kernel = await deploy("BQMLDSA65Kernel", [helperReceipt.contractAddress]);
  const mlVerifier = await deploy("BQMLDSA65Verifier", [await kernel.contract.getAddress()]);
  const slhVerifier = await deploy("SLHDSASHA2128sVerifier");
  const registry = await deploy("BQRegistry");

  // Ephemeral test keys only — never Key v0, never written to disk.
  const ml = ml_dsa65.keygen(new Uint8Array(32).fill(11));
  const slh = slh_dsa_sha2_128s.keygen(new Uint8Array(48).fill(12));

  // Keys pre-registered in separate transactions (deploy page flow):
  // eth_call predicts the handle, then the real register transaction.
  const mlKey = await mlVerifier.contract.register.staticCall(ml.publicKey);
  const mlReg = await (await mlVerifier.contract.register(ml.publicKey)).wait();
  console.log(`register ML-DSA-65 key: ${mlReg.gasUsed.toString()} gas, handle ${mlKey}`);
  const slhKey = await slhVerifier.contract.register.staticCall(slh.publicKey);
  const slhRegTx = await signer.sendTransaction({
    to: await slhVerifier.contract.getAddress(),
    data: slhVerifier.contract.interface.encodeFunctionData("register", [slh.publicKey]),
  });
  const slhReg = await slhRegTx.wait();
  console.log(`register SLH-DSA key: ${slhReg.gasUsed.toString()} gas`);
  const launcher = await deploy("BQClankerLauncher", [
    await mlVerifier.contract.getAddress(),
    await slhVerifier.contract.getAddress(),
    await registry.contract.getAddress(),
    CLANKER_V5_FACTORY,
    mlKey,
    slhKey,
    ethers.keccak256(ml.publicKey),
    ethers.keccak256(slh.publicKey),
    0,
  ]);
  const setReceipt = await (await registry.contract.setLauncher(await launcher.contract.getAddress())).wait();
  console.log(`registry.setLauncher: ${setReceipt.gasUsed.toString()} gas`);

  const digest = ethers.keccak256(ethers.toUtf8Bytes("bq-clank fork check digest"));
  const mlSig = ml_dsa65.sign(ethers.getBytes(digest), ml.secretKey);
  const slhSig = slh_dsa_sha2_128s.sign(ethers.getBytes(digest), slh.secretKey);
  const [mlValid, slhValid] = await launcher.contract.isValidDualSignature(digest, mlSig, slhSig);
  const dualGas = await launcher.contract.isValidDualSignature.estimateGas(digest, mlSig, slhSig);
  console.log(`isValidDualSignature: ML=${mlValid} SLH=${slhValid} gas=${dualGas.toString()}`);
  if (!mlValid || !slhValid) throw new Error("dual signature check failed on fork");
  console.log("Fork check OK. No token launched, Clanker factory never called.");
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
