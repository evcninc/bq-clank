const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { ethers } = require("hardhat");

// BQMLDSA65Verifier tests with REAL ML-DSA-65 keys/signatures from
// @noble/post-quantum (the same library api/seal.js signs with) and the
// real SLH-DSA-SHA2-128s verifier from solidity-pqc. Test keys are
// ephemeral, derived from fixed seeds in memory only — never Key v0.
// The launcher end-to-end test uses MockClankerFactory: no Clanker token
// is created anywhere in this suite.

const VALID = "0x024ad318";
const INVALID = "0xffffffff";

async function deployHelper(signer) {
  const runtime = fs
    .readFileSync(path.join(__dirname, "../node_modules/solidity-pqc/helpers/f1600_170.hex"), "utf8")
    .trim()
    .replace(/^0x/, "");
  const init = "0x61" + (runtime.length / 2).toString(16).padStart(4, "0") + "8061000b5f395ff3" + runtime;
  const tx = await signer.sendTransaction({ data: init });
  const receipt = await tx.wait();
  return { address: receipt.contractAddress, gas: receipt.gasUsed };
}

async function expectCustomError(promise, contract, errorName) {
  try {
    const tx = await promise;
    if (tx && tx.wait) await tx.wait();
  } catch (e) {
    const data = e.data ?? e.info?.error?.data ?? e.error?.data;
    if (data) {
      const parsed = contract.interface.parseError(data);
      assert.equal(parsed && parsed.name, errorName, `expected ${errorName}, got ${parsed && parsed.name}`);
      return;
    }
    assert.ok(String(e.message).includes(errorName), `expected ${errorName}, got: ${e.message}`);
    return;
  }
  assert.fail(`expected revert ${errorName}, but the call succeeded`);
}

describe("BQMLDSA65Verifier (real ML-DSA-65 + SLH-DSA)", function () {
  this.timeout(600000);

  let signer, creator;
  let helper, kernel, mlVerifier, slhVerifier;
  let ml, mlKey, mlKey2, slh;
  let ml_dsa65, slh_dsa_sha2_128s;
  const digest = ethers.keccak256(ethers.toUtf8Bytes("bq-clank mldsa65 test digest"));
  const otherDigest = ethers.keccak256(ethers.toUtf8Bytes("bq-clank other digest"));

  before(async function () {
    ({ ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js"));
    ({ slh_dsa_sha2_128s } = await import("@noble/post-quantum/slh-dsa.js"));
    [signer, creator] = await ethers.getSigners();

    helper = await deployHelper(signer);
    kernel = await (await ethers.getContractFactory("BQMLDSA65Kernel")).deploy(helper.address);
    mlVerifier = await (await ethers.getContractFactory("BQMLDSA65Verifier")).deploy(await kernel.getAddress());
    slhVerifier = await (await ethers.getContractFactory("SLHDSASHA2128sVerifier")).deploy();

    for (const [name, gas] of [
      ["f1600 helper", helper.gas],
      ["BQMLDSA65Kernel", (await kernel.deploymentTransaction().wait()).gasUsed],
      ["BQMLDSA65Verifier", (await mlVerifier.deploymentTransaction().wait()).gasUsed],
      ["SLHDSASHA2128sVerifier", (await slhVerifier.deploymentTransaction().wait()).gasUsed],
    ]) {
      console.log(`      deploy ${name}: ${gas.toString()} gas`);
    }

    ml = ml_dsa65.keygen(new Uint8Array(32).fill(7));
    assert.equal(ml.publicKey.length, 1952);
    mlKey = await mlVerifier.register.staticCall(ml.publicKey);
    const registerTx = await mlVerifier.register(ml.publicKey);
    const registerReceipt = await registerTx.wait();
    console.log("      register ML-DSA-65 key:", registerReceipt.gasUsed.toString(), "gas");
    assert.equal(ethers.getBytes(mlKey).length, 40, "key handle is a 40-byte pointer pair");

    const ml2 = ml_dsa65.keygen(new Uint8Array(32).fill(8));
    mlKey2 = await mlVerifier.register.staticCall(ml2.publicKey);
    await (await mlVerifier.register(ml2.publicKey)).wait();

    slh = slh_dsa_sha2_128s.keygen(new Uint8Array(48).fill(9));
    assert.equal(slh.publicKey.length, 32);
  });

  it("verifies a real ML-DSA-65 signature over the digest", async function () {
    const signature = ml_dsa65.sign(ethers.getBytes(digest), ml.secretKey);
    assert.equal(signature.length, 3309);
    assert.equal(await mlVerifier.verify(mlKey, digest, signature), VALID);
    const gas = await mlVerifier.verify.estimateGas(mlKey, digest, signature);
    console.log("      verify ML-DSA-65 gas:", gas.toString());
  });

  it("rejects tampered signature, other digest, and wrong lengths", async function () {
    const signature = ml_dsa65.sign(ethers.getBytes(digest), ml.secretKey);
    const tampered = Uint8Array.from(signature);
    tampered[100] ^= 1;
    assert.equal(await mlVerifier.verify(mlKey, digest, tampered), INVALID);
    const tamperedHint = Uint8Array.from(signature);
    tamperedHint[3300] ^= 1;
    assert.equal(await mlVerifier.verify(mlKey, digest, tamperedHint), INVALID);
    assert.equal(await mlVerifier.verify(mlKey, otherDigest, signature), INVALID);
    assert.equal(await mlVerifier.verify(mlKey, digest, signature.slice(0, 3308)), INVALID);
    assert.equal(await mlVerifier.verify(mlKey, digest, new Uint8Array(3309)), INVALID);
    assert.equal(await mlVerifier.verify("0x1234", digest, signature), INVALID);
    assert.equal(await mlVerifier.verify(mlKey.slice(0, 42), digest, signature), INVALID);
  });

  it("rejects unregistered, swapped, and mixed pointer pairs (key substitution)", async function () {
    const signature = ml_dsa65.sign(ethers.getBytes(digest), ml.secretKey);
    const p1 = mlKey.slice(0, 42);
    const p2 = "0x" + mlKey.slice(42);
    const q1 = mlKey2.slice(0, 42);
    const q2 = "0x" + mlKey2.slice(42);
    assert.equal(await mlVerifier.isRegisteredPair(p1, p2), true);
    assert.equal(await mlVerifier.isRegisteredPair(p2, p1), false);
    assert.equal(await mlVerifier.isRegisteredPair(p1, q2), false);
    // Swapped halves, mixed halves from two real registrations, and a
    // fabricated pair must all fail even with a genuine signature.
    assert.equal(await mlVerifier.verify(p2 + p1.slice(2), digest, signature), INVALID);
    assert.equal(await mlVerifier.verify(p1 + q2.slice(2), digest, signature), INVALID);
    assert.equal(await mlVerifier.verify(q1 + p2.slice(2), digest, signature), INVALID);
    const fake = "0x" + "00".repeat(19) + "01" + "00".repeat(19) + "02";
    assert.equal(await mlVerifier.verify(fake, digest, signature), INVALID);
    assert.equal(
      await mlVerifier.publicKeyHashOfPair(ethers.keccak256(ethers.concat([p1, p2]))),
      ethers.keccak256(ml.publicKey)
    );
  });

  it("register rejects wrong-length public keys", async function () {
    await expectCustomError(mlVerifier.register(new Uint8Array(1951)), mlVerifier, "BadPublicKeyLength");
    await expectCustomError(mlVerifier.register(new Uint8Array(1953)), mlVerifier, "BadPublicKeyLength");
    await expectCustomError(mlVerifier.register("0x"), mlVerifier, "BadPublicKeyLength");
    await expectCustomError(mlVerifier.register(slh.publicKey), mlVerifier, "BadPublicKeyLength");
  });

  it("constructor binds the helper by code hash", async function () {
    const Kernel = await ethers.getContractFactory("BQMLDSA65Kernel");
    await expectCustomError(Kernel.deploy(creator.address), kernel, "BadHelper");
    await expectCustomError(Kernel.deploy(await mlVerifier.getAddress()), kernel, "BadHelper");
    const Verifier = await ethers.getContractFactory("BQMLDSA65Verifier");
    await expectCustomError(Verifier.deploy(ethers.ZeroAddress), mlVerifier, "ZeroAddress");
  });

  it("launcher end-to-end with real ML+SLH verifiers and MOCK factory (no Clanker token)", async function () {
    const registry = await (await ethers.getContractFactory("BQRegistry")).deploy();
    const factory = await (await ethers.getContractFactory("MockClankerFactory")).deploy();
    // Pre-register keys in their own transactions, exactly like the
    // deploy page: eth_call predicts the handle, then the real register tx.
    const mlKey = await mlVerifier.register.staticCall(ml.publicKey);
    const mlRegReceipt = await (await mlVerifier.register(ml.publicKey)).wait();
    console.log("      register ML-DSA-65 key (separate tx):", mlRegReceipt.gasUsed.toString(), "gas");
    assert.equal(ethers.getBytes(mlKey).length, 40);
    // SLH register is pure (handle = public key); the deploy page still
    // sends it as its own small transaction for a uniform flow.
    const slhKey = await slhVerifier.register.staticCall(slh.publicKey);
    const slhRegGas = await slhVerifier.register.estimateGas(slh.publicKey);
    console.log("      register SLH-DSA key (separate tx est.):", slhRegGas.toString(), "gas");
    const launcher = await (
      await ethers.getContractFactory("BQClankerLauncher")
    ).deploy(
      await mlVerifier.getAddress(),
      await slhVerifier.getAddress(),
      await registry.getAddress(),
      await factory.getAddress(),
      mlKey,
      slhKey,
      ethers.keccak256(ml.publicKey),
      ethers.keccak256(slh.publicKey),
      0
    );
    const launcherReceipt = await launcher.deploymentTransaction().wait();
    console.log("      deploy BQClankerLauncher (pre-registered keys):", launcherReceipt.gasUsed.toString(), "gas");
    await registry.setLauncher(await launcher.getAddress());

    // The pre-registered handle is bound to the same public key hash.
    assert.equal(await launcher.mlPublicKeyHash(), ethers.keccak256(ml.publicKey));
    assert.equal(await launcher.slhPublicKeyHash(), ethers.keccak256(slh.publicKey));
    assert.equal(ethers.getBytes(await launcher.mlKey()).length, 40);
    assert.equal(await launcher.slhKey(), ethers.hexlify(slh.publicKey));

    const token = await (await ethers.getContractFactory("MockToken")).deploy();
    const tokenAddr = await token.getAddress();
    const manifestHash = ethers.keccak256(ethers.toUtf8Bytes("bq-clank real-verifier manifest"));
    const calldata = "0xdeadbeef" + "00".repeat(32);
    const value = ethers.parseEther("0.01");
    const deadline = (await ethers.provider.getBlock("latest")).timestamp + 3600;
    const nonce = await launcher.nonceOf(creator.address);
    const launchDigest = await launcher.digestFor(
      creator.address, tokenAddr, manifestHash, calldata, value, deadline, nonce
    );
    const mlSig = ml_dsa65.sign(ethers.getBytes(launchDigest), ml.secretKey);
    const slhSig = slh_dsa_sha2_128s.sign(ethers.getBytes(launchDigest), slh.secretKey);
    assert.equal(slhSig.length, 7856);
    assert.deepEqual([...(await launcher.isValidDualSignature(launchDigest, mlSig, slhSig))], [true, true]);
    const dualGas = await launcher.isValidDualSignature.estimateGas(launchDigest, mlSig, slhSig);
    console.log("      isValidDualSignature (ML+SLH) gas:", dualGas.toString());

    const badMl = Uint8Array.from(mlSig);
    badMl[200] ^= 1;
    assert.deepEqual([...(await launcher.isValidDualSignature(launchDigest, badMl, slhSig))], [false, true]);
    await expectCustomError(
      launcher.connect(creator).launch(tokenAddr, manifestHash, calldata, deadline, badMl, slhSig, { value }),
      launcher,
      "BadMLSignature"
    );

    const tx = await launcher
      .connect(creator)
      .launch(tokenAddr, manifestHash, calldata, deadline, mlSig, slhSig, { value });
    const receipt = await tx.wait();
    console.log("      launch tx gas (real ML+SLH, mock factory):", receipt.gasUsed.toString());
    assert.equal((await registry.getRecord(tokenAddr)).exists, true);
    assert.equal(await launcher.nonceOf(creator.address), 1n);
    assert.equal(await factory.calls(), 1n);

    // Replay of the same pair fails.
    await expectCustomError(
      launcher.connect(creator).launch(tokenAddr, manifestHash, calldata, deadline, mlSig, slhSig, { value }),
      launcher,
      "AlreadyRecorded"
    );
  });

  it("launcher rejects bad handles; a wrong handle only fails verify (no forgery)", async function () {
    const registry = await (await ethers.getContractFactory("BQRegistry")).deploy();
    const factory = await (await ethers.getContractFactory("MockClankerFactory")).deploy();
    const Launcher = await ethers.getContractFactory("BQClankerLauncher");
    const base = [
      await mlVerifier.getAddress(),
      await slhVerifier.getAddress(),
      await registry.getAddress(),
      await factory.getAddress(),
    ];
    const mlHash = ethers.keccak256(ml.publicKey);
    const slhHash = ethers.keccak256(slh.publicKey);
    const mlKey = await mlVerifier.register.staticCall(ml.publicKey);
    await (await mlVerifier.register(ml.publicKey)).wait();
    // Wrong-length handle reverts.
    let reverted = false;
    try { await Launcher.deploy(...base, "0x1234", slh.publicKey, mlHash, slhHash, 0); } catch { reverted = true; }
    assert.equal(reverted, true);
    // Fabricated 40-byte handle deploys but dual verify is false: DoS only.
    const fakeKey = "0x" + "00".repeat(19) + "01" + "00".repeat(19) + "02";
    const bad = await Launcher.deploy(...base, fakeKey, slh.publicKey, mlHash, slhHash, 0);
    const digest = ethers.keccak256(ethers.toUtf8Bytes("bq wrong handle digest"));
    const mlSig = ml_dsa65.sign(ethers.getBytes(digest), ml.secretKey);
    const slhSig = slh_dsa_sha2_128s.sign(ethers.getBytes(digest), slh.secretKey);
    assert.deepEqual([...(await bad.isValidDualSignature(digest, mlSig, slhSig))], [false, true]);
    // Correct handle verifies true/true.
    const good = await Launcher.deploy(...base, mlKey, slh.publicKey, mlHash, slhHash, 0);
    assert.deepEqual([...(await good.isValidDualSignature(digest, mlSig, slhSig))], [true, true]);
  });
});
