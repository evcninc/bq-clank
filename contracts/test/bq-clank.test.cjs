const assert = require("node:assert/strict");
const { ethers } = require("hardhat");

// BQ CLANK local tests. MockBQVerifier accepts
//   signature = keccak256(abi.encode(key, digest))  (32 bytes)
// where key == the public key passed to register(). NOT real PQ crypto —
// these tests exercise the gate logic (both signatures required, nonce,
// deadline, registry), not ML-DSA-65 / SLH-DSA verification itself.

const ML_PUBLIC_KEY = "0x" + "11".repeat(40); // 40-byte handle stand-in, mock only
const SLH_PUBLIC_KEY = "0x" + "22".repeat(32);
const KEY_VERSION = 1n;
const MANIFEST_HASH = ethers.keccak256(ethers.toUtf8Bytes("bq-clank manifest v1"));
const CLANKER_CALLDATA = "0xdeadbeef" + "00".repeat(32);
const VALUE = ethers.parseEther("0.01");
const BAD_SIG = "0x" + "ff".repeat(32);

function mockSign(key, digest) {
  const encoded = ethers.AbiCoder.defaultAbiCoder().encode(["bytes", "bytes32"], [key, digest]);
  return ethers.keccak256(encoded);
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

function findEvent(receipt, contract, eventName) {
  for (const log of receipt.logs) {
    try {
      const parsed = contract.interface.parseLog(log);
      if (parsed && parsed.name === eventName) return parsed;
    } catch {}
  }
  return null;
}

describe("BQ CLANK dual PQ launch gate", function () {
  let deployer, creator, other;
  let mlVerifier, slhVerifier, registry, factory, launcher, token;

  beforeEach(async function () {
    [deployer, creator, other] = await ethers.getSigners();

    mlVerifier = await (await ethers.getContractFactory("MockBQVerifier")).deploy();
    slhVerifier = await (await ethers.getContractFactory("MockBQVerifier")).deploy();
    registry = await (await ethers.getContractFactory("BQRegistry")).deploy();
    factory = await (await ethers.getContractFactory("MockClankerFactory")).deploy();
    // Keys are pre-registered in separate transactions (smart-account
    // wallets reject the old single ~16.25M-gas constructor).
    const mlKey = await mlVerifier.register.staticCall(ML_PUBLIC_KEY); // mock register is pure
    const slhKey = await slhVerifier.register.staticCall(SLH_PUBLIC_KEY);
    launcher = await (
      await ethers.getContractFactory("BQClankerLauncher")
    ).deploy(
      await mlVerifier.getAddress(),
      await slhVerifier.getAddress(),
      await registry.getAddress(),
      await factory.getAddress(),
      mlKey,
      slhKey,
      ethers.keccak256(ML_PUBLIC_KEY),
      ethers.keccak256(SLH_PUBLIC_KEY),
      KEY_VERSION
    );
    await registry.setLauncher(await launcher.getAddress());
    // Pre-deployed dummy token: expectedToken already has code, so the
    // launcher's post-call code.length check passes (on Base the address
    // is predicted from Clanker's CREATE2 salt instead).
    token = await (await ethers.getContractFactory("MockToken")).deploy();
  });

  async function signLaunch({ from = creator, tokenAddr, manifestHash = MANIFEST_HASH, calldata = CLANKER_CALLDATA, value = VALUE, deadline } = {}) {
    if (deadline === undefined) {
      deadline = (await ethers.provider.getBlock("latest")).timestamp + 3600;
    }
    if (tokenAddr === undefined) tokenAddr = await token.getAddress();
    const nonce = await launcher.nonceOf(from.address);
    const digest = await launcher.digestFor(from.address, tokenAddr, manifestHash, calldata, value, deadline, nonce);
    return {
      tokenAddr,
      manifestHash,
      calldata,
      value,
      deadline,
      nonce,
      digest,
      mlSig: mockSign(ML_PUBLIC_KEY, digest),
      slhSig: mockSign(SLH_PUBLIC_KEY, digest),
    };
  }

  function launch(from, s, overrides = {}) {
    return launcher
      .connect(from)
      .launch(
        overrides.tokenAddr ?? s.tokenAddr,
        overrides.manifestHash ?? s.manifestHash,
        overrides.calldata ?? s.calldata,
        overrides.deadline ?? s.deadline,
        overrides.mlSig ?? s.mlSig,
        overrides.slhSig ?? s.slhSig,
        { value: overrides.value ?? s.value }
      );
  }

  it("valid dual signature launches, records registry, bumps nonce, forwards value", async function () {
    const s = await signLaunch();
    const tx = await launch(creator, s);
    const receipt = await tx.wait();
    console.log("      launch tx gas (mock verifiers):", receipt.gasUsed.toString());

    const launched = findEvent(receipt, launcher, "Launched");
    assert.ok(launched, "Launched event missing");
    assert.equal(launched.args.creator, creator.address);
    assert.equal(launched.args.expectedToken, s.tokenAddr);
    assert.equal(launched.args.manifestHash, MANIFEST_HASH);
    assert.equal(launched.args.digest, s.digest);

    const recorded = findEvent(receipt, registry, "Recorded");
    assert.ok(recorded, "Recorded event missing");
    assert.equal(recorded.args.token, s.tokenAddr);
    assert.equal(recorded.args.creator, creator.address);
    assert.equal(recorded.args.keyVersion, KEY_VERSION);

    const record = await registry.getRecord(s.tokenAddr);
    assert.equal(record.exists, true);
    assert.equal(record.creator, creator.address);
    assert.equal(record.manifestHash, MANIFEST_HASH);
    assert.equal(record.digest, s.digest);
    assert.equal(record.keyVersion, KEY_VERSION);
    assert.ok(record.timestamp > 0n);

    assert.equal(await launcher.nonceOf(creator.address), 1n);
    assert.equal(await factory.calls(), 1n);
    assert.equal(await factory.lastCaller(), await launcher.getAddress());
    assert.equal(await factory.lastValue(), VALUE);
    assert.equal(await factory.lastCallHash(), ethers.keccak256(CLANKER_CALLDATA));
  });

  it("dev-buy output landing in the launcher is forwarded to the creator", async function () {
    await factory.setDevBuy(await token.getAddress(), 388738n);
    const s = await signLaunch();
    const tx = await launch(creator, s);
    const receipt = await tx.wait();
    assert.equal(await token.balanceOf(creator.address), 388738n);
    assert.equal(await token.balanceOf(await launcher.getAddress()), 0n);
    const fwd = findEvent(receipt, launcher, "DevBuyForwarded");
    assert.ok(fwd, "DevBuyForwarded event missing");
    assert.equal(fwd.args.amount, 388738n);
  });

  it("digestFor matches the off-chain abi.encode spec byte-for-byte", async function () {
    const s = await signLaunch();
    const chainId = (await ethers.provider.getNetwork()).chainId;
    const encoded = ethers.AbiCoder.defaultAbiCoder().encode(
      ["string", "uint256", "address", "address", "address", "bytes32", "bytes32", "uint256", "uint256", "uint256"],
      [
        "BQCLANK.ClankerV5.Launcher.v1",
        chainId,
        await launcher.getAddress(),
        creator.address,
        s.tokenAddr,
        MANIFEST_HASH,
        ethers.keccak256(CLANKER_CALLDATA),
        VALUE,
        s.deadline,
        s.nonce,
      ]
    );
    assert.equal(ethers.keccak256(encoded), s.digest);
    assert.equal(await launcher.domain(), "BQCLANK.ClankerV5.Launcher.v1");
  });

  it("isValidDualSignature reports each signature independently", async function () {
    const s = await signLaunch();
    assert.deepEqual([...(await launcher.isValidDualSignature(s.digest, s.mlSig, s.slhSig))], [true, true]);
    assert.deepEqual([...(await launcher.isValidDualSignature(s.digest, BAD_SIG, s.slhSig))], [false, true]);
    assert.deepEqual([...(await launcher.isValidDualSignature(s.digest, s.mlSig, BAD_SIG))], [true, false]);
  });

  it("bad ML-DSA signature reverts BadMLSignature, nonce untouched", async function () {
    const s = await signLaunch();
    await expectCustomError(launch(creator, s, { mlSig: BAD_SIG }), launcher, "BadMLSignature");
    assert.equal(await launcher.nonceOf(creator.address), 0n);
    assert.equal(await factory.calls(), 0n);
  });

  it("bad SLH-DSA signature reverts BadSLHSignature even with valid ML", async function () {
    const s = await signLaunch();
    await expectCustomError(launch(creator, s, { slhSig: BAD_SIG }), launcher, "BadSLHSignature");
    assert.equal(await launcher.nonceOf(creator.address), 0n);
    assert.equal(await factory.calls(), 0n);
  });

  it("replay after a successful launch fails (recorded token + moved nonce)", async function () {
    const s = await signLaunch();
    await launch(creator, s);

    // Exact replay: same token is already recorded.
    await expectCustomError(launch(creator, s), launcher, "AlreadyRecorded");

    // Same signatures aimed at a fresh token: digest changed (nonce moved
    // and token differs), so the old pair no longer verifies.
    const token2 = await (await ethers.getContractFactory("MockToken")).deploy();
    await expectCustomError(
      launch(creator, s, { tokenAddr: await token2.getAddress() }),
      launcher,
      "BadMLSignature"
    );
  });

  it("expired deadline reverts Expired", async function () {
    const past = (await ethers.provider.getBlock("latest")).timestamp - 10;
    const s = await signLaunch({ deadline: past });
    await expectCustomError(launch(creator, s), launcher, "Expired");
  });

  it("same token twice reverts AlreadyRecorded even with fresh signatures", async function () {
    const s1 = await signLaunch();
    await launch(creator, s1);
    const s2 = await signLaunch(); // fresh nonce, valid pair, same token
    await expectCustomError(launch(creator, s2), launcher, "AlreadyRecorded");
  });

  it("zero expectedToken reverts ZeroAddress", async function () {
    const s = await signLaunch({ tokenAddr: ethers.ZeroAddress });
    await expectCustomError(launch(creator, s), launcher, "ZeroAddress");
  });

  it("factory failure reverts CallFailed and does not record or burn the nonce", async function () {
    await factory.setShouldFail(true);
    const s = await signLaunch();
    await expectCustomError(launch(creator, s), launcher, "CallFailed");
    assert.equal((await registry.getRecord(s.tokenAddr)).exists, false);
    assert.equal(await launcher.nonceOf(creator.address), 0n);
  });

  it("expectedToken with no code after the factory call reverts TokenNotDeployed", async function () {
    const s = await signLaunch({ tokenAddr: other.address }); // EOA, no code
    await expectCustomError(launch(creator, s), launcher, "TokenNotDeployed");
    assert.equal((await registry.getRecord(other.address)).exists, false);
  });

  it("registry: launcher set once by deployer only, record is launcher-only", async function () {
    await expectCustomError(registry.setLauncher(other.address), registry, "LauncherAlreadySet");
    await expectCustomError(
      registry.connect(other).record(other.address, other.address, MANIFEST_HASH, MANIFEST_HASH, KEY_VERSION),
      registry,
      "NotLauncher"
    );

    const fresh = await (await ethers.getContractFactory("BQRegistry")).deploy();
    await expectCustomError(fresh.connect(other).setLauncher(other.address), fresh, "NotDeployer");
  });

  it("reports local deploy gas", async function () {
    for (const [name, contract] of [
      ["MockBQVerifier", mlVerifier],
      ["BQRegistry", registry],
      ["MockClankerFactory", factory],
      ["BQClankerLauncher", launcher],
    ]) {
      const receipt = await contract.deploymentTransaction().wait();
      console.log(`      deploy ${name}: ${receipt.gasUsed.toString()} gas`);
    }
  });
});
