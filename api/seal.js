// POST /api/seal — the BQ CLANK dual-PQ gate, server side.
//
// Flow (same working model as pqclank.com):
//   1. Validate the launch form (creator wallet, name, symbol, tax 1–10%,
//      holder-dividends or creator-fees routing, ETH pair, dev buy).
//   2. Build the exact Clanker v5 deploy transaction with the BQ launcher
//      contract as caller, so the CREATE2 salt/address match what the
//      launcher will execute on-chain.
//   3. Hash a canonical manifest + the exact calldata/value/deadline/nonce
//      into one digest and seal it with BOTH protocol keys:
//      ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205).
//   4. Return the seal package. The user's wallet sends one transaction to
//      BQClankerLauncher.launch(...); the contract verifies both seals
//      on-chain before calling Clanker. Miss either one and it reverts.
//
// Fail-closed: without the launcher address and both protocol keys in env
// this endpoint refuses to seal. Nothing here broadcasts a transaction.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { Clanker } from 'clanker-sdk/v5';
import { encodeAbiParameters, encodeFunctionData, isAddress, keccak256, parseEther, toBytes } from 'viem';
import { base } from 'viem/chains';
import {
  DOMAIN, DIVIDEND_MIN_HOLDING, LAUNCHER_ABI,
  bytesToHex, config, protocolKeys, publicClient,
} from './_bq.js';

const SEAL_TTL_SECONDS = 600;

function cleanText(v, max) {
  return String(v == null ? '' : v).trim().slice(0, max);
}

function parseLogo(dataUrl) {
  if (!dataUrl) return null;
  if (typeof dataUrl !== 'string') return { error: 'Invalid logo.' };
  const m = /^data:image\/(png|jpeg|webp|gif);base64,([A-Za-z0-9+/=]+)$/.exec(dataUrl);
  if (!m) return { error: 'Logo must be a PNG, JPG, WebP or GIF image.' };
  const buf = Buffer.from(m[2], 'base64');
  if (buf.length > 2_000_000) return { error: 'Logo is too big (max 2 MB).' };
  const magic = {
    png: buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47,
    jpeg: buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff,
    gif: buf.toString('ascii', 0, 4) === 'GIF8',
    webp: buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP',
  }[m[1]];
  if (!magic) return { error: 'Logo file does not match its image type.' };
  return { buf, mime: 'image/' + m[1], ext: m[1] === 'jpeg' ? 'jpg' : m[1] };
}

async function pinLogoToIpfs(logo) {
  const jwt = process.env.PINATA_JWT;
  const errors = [];
  // Pinata v3 uploads API (current keys)
  try {
    const form = new FormData();
    form.append('file', new Blob([logo.buf], { type: logo.mime }), 'bq-clank-logo.' + logo.ext);
    form.append('network', 'public');
    const r = await fetch('https://uploads.pinata.cloud/v3/files', {
      method: 'POST',
      headers: { authorization: 'Bearer ' + jwt },
      body: form,
      signal: AbortSignal.timeout(30000),
    });
    if (r.ok) {
      const j = await r.json();
      const cid = j && j.data && (j.data.cid || j.data.IpfsHash);
      if (cid) return 'ipfs://' + cid;
      errors.push('v3 returned no CID');
    } else {
      errors.push('v3 ' + r.status + ': ' + (await r.text().catch(() => '')).replace(/\s+/g, ' ').slice(0, 140));
    }
  } catch (e) { errors.push('v3 ' + String(e.message || e).slice(0, 100)); }
  // Legacy pinning API (older keys)
  try {
    const form = new FormData();
    form.append('file', new Blob([logo.buf], { type: logo.mime }), 'bq-clank-logo.' + logo.ext);
    const r = await fetch('https://api.pinata.cloud/pinning/pinFileToIPFS', {
      method: 'POST',
      headers: { authorization: 'Bearer ' + jwt },
      body: form,
      signal: AbortSignal.timeout(30000),
    });
    if (r.ok) {
      const j = await r.json();
      if (j.IpfsHash) return 'ipfs://' + j.IpfsHash;
      errors.push('legacy returned no hash');
    } else {
      errors.push('legacy ' + r.status + ': ' + (await r.text().catch(() => '')).replace(/\s+/g, ' ').slice(0, 140));
    }
  } catch (e) { errors.push('legacy ' + String(e.message || e).slice(0, 100)); }
  throw new Error('Logo pinning failed (Pinata ' + errors.join(' | ') + '). Launch stopped — your token will not go live without its logo.');
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST only' });
  const cfg = config();
  const keys = protocolKeys();
  if (!cfg.launcher || !keys) {
    return res.status(503).json({
      configured: false,
      error: 'BQ CLANK launcher is not deployed yet. The dual-PQ gate opens once the launcher contract and protocol keys are configured — nothing was sealed or sent.',
    });
  }

  const body = req.body || {};
  const creator = cleanText(body.creator, 42);
  const name = cleanText(body.name, 64);
  const symbol = cleanText(body.symbol, 16).replace(/^\$/, '').toUpperCase();
  const description = cleanText(body.description, 500);
  const tax = Number(body.tax == null ? 2 : body.tax);
  const routing = body.routing === 'creator' ? 'creator' : 'dividends';
  const devBuyEth = cleanText(body.devBuyEth == null ? '0' : body.devBuyEth, 32) || '0';
  const socials = Array.isArray(body.socials)
    ? body.socials.slice(0, 4)
        .map(s => ({ platform: cleanText(s && s.platform, 24).toLowerCase(), url: cleanText(s && s.url, 200) }))
        .filter(s => s.platform && /^https:\/\//.test(s.url))
    : [];

  if (!isAddress(creator)) return res.status(400).json({ error: 'Connect a Base wallet first — the creator address is invalid.' });
  if (!name) return res.status(400).json({ error: 'Token name is required.' });
  if (!/^[A-Z0-9]{1,16}$/.test(symbol)) return res.status(400).json({ error: 'Symbol must be 1–16 letters/numbers.' });
  if (!(tax >= 1 && tax <= 10)) return res.status(400).json({ error: 'Tax must be 1–10%.' });
  // Dev-buy output lands in the launcher contract (Clanker sends it to the
  // factory caller), and the launcher has no rescue path. Refuse dev buys
  // until launcher v2 forwards bought tokens to the creator.
  if (devBuyEth !== '0' && Number(devBuyEth) > 0 && process.env.BQ_LAUNCHER_V2 !== '1') {
    return res.status(400).json({ error: 'Dev buy is temporarily disabled: bought tokens would land in the launcher contract instead of your wallet. Launch with dev buy 0 and buy right after launch.' });
  }
  let devBuyWei;
  try {
    devBuyWei = parseEther(devBuyEth);
    if (devBuyWei < 0n) throw new Error('negative');
  } catch {
    return res.status(400).json({ error: 'Dev buy must be an ETH amount like 0.002.' });
  }

  const logo = parseLogo(body.logoDataUrl);
  if (logo && logo.error) return res.status(400).json({ error: logo.error });
  let image = cleanText(body.imageUrl, 300);
  if (image && !/^(https:\/\/|ipfs:\/\/)/.test(image)) return res.status(400).json({ error: 'Image URL must start with https:// or ipfs://.' });
  if (logo) {
    if (!process.env.PINATA_JWT) {
      return res.status(503).json({ configured: false, error: 'Logo upload received, but PINATA_JWT is not set on the server, so it cannot be pinned to IPFS yet. Remove the logo or set an image URL — the launch will not silently go live without its logo.' });
    }
    try {
      image = await pinLogoToIpfs(logo);
    } catch (e) {
      return res.status(502).json({ error: String(e.message || e).slice(0, 300) });
    }
  }

  try {
    const client = publicClient();
    const token = {
      name,
      symbol,
      chainId: base.id,
      ...(image ? { image } : {}),
      tokenAdmin: creator,
      buyFee: tax,
      sellFee: tax,
      ...(routing === 'dividends'
        ? { dividends: { share: 100, minimumHolding: DIVIDEND_MIN_HOLDING } }
        : {}),
      ...(devBuyWei > 0n ? { devBuy: { ethAmount: devBuyEth, recipient: creator } } : {}),
      metadata: {
        ...(description ? { description } : {}),
        ...(socials.length ? { socialMediaUrls: socials } : {}),
      },
      context: { interface: 'BQ CLANK' },
    };

    // Caller is the launcher contract: it is msg.sender when it forwards
    // the calldata to Clanker, so salt mining and the predicted token
    // address must be computed for the launcher, not the user wallet.
    // The SDK simulates the dev buy from the caller (the launcher contract,
    // balance 0) to set minAmountOut. Give the simulation a state override
    // balance — the real ETH arrives with the user's launch transaction.
    const simClient = Object.create(client);
    simClient.simulateContract = args => client.simulateContract({
      ...args,
      stateOverride: [{ address: cfg.launcher, balance: parseEther('10') }],
    });
    const clanker = new Clanker({ publicClient: simClient });
    const tx = await clanker.getDeployTransaction(token, { account: cfg.launcher });
    const clankerCalldata = encodeFunctionData({ abi: tx.abi, functionName: tx.functionName, args: tx.args });
    const value = BigInt(tx.value || 0n);
    const expectedToken = tx.expectedAddress;
    if (!expectedToken || !isAddress(expectedToken)) throw new Error('Clanker SDK did not predict a token address.');

    const nonce = await client.readContract({
      address: cfg.launcher, abi: LAUNCHER_ABI, functionName: 'nonceOf', args: [creator],
    });
    const deadline = BigInt(Math.floor(Date.now() / 1000) + SEAL_TTL_SECONDS);

    const manifest = {
      protocol: DOMAIN,
      chainId: 8453,
      launcher: cfg.launcher,
      creator,
      expectedToken,
      name,
      symbol,
      description,
      image: image || null,
      socials,
      taxPercent: tax,
      routing: routing === 'dividends' ? 'holder-dividends' : 'creator-fees',
      pair: 'ETH',
      supply: '1000000000',
      devBuyEth,
      valueWei: value.toString(),
      deadline: deadline.toString(),
      nonce: nonce.toString(),
      keyVersion: cfg.keyVersion,
    };
    const manifestHash = keccak256(toBytes(JSON.stringify(manifest)));
    const digest = keccak256(encodeAbiParameters(
      [
        { type: 'string' }, { type: 'uint256' }, { type: 'address' },
        { type: 'address' }, { type: 'address' }, { type: 'bytes32' },
        { type: 'bytes32' }, { type: 'uint256' }, { type: 'uint256' },
        { type: 'uint256' },
      ],
      [
        DOMAIN, 8453n, cfg.launcher, creator, expectedToken, manifestHash,
        keccak256(clankerCalldata), value, deadline, nonce,
      ],
    ));

    const digestBytes = Buffer.from(digest.slice(2), 'hex');
    const mlSignature = ml_dsa65.sign(digestBytes, keys.ml.secretKey);
    const slhSignature = slh_dsa_sha2_128s.sign(digestBytes, keys.slh.secretKey);
    // Self-check before handing the package out: a seal that does not
    // verify here would only revert on-chain and burn the user's gas.
    if (!ml_dsa65.verify(mlSignature, digestBytes, keys.ml.publicKey)
      || !slh_dsa_sha2_128s.verify(slhSignature, digestBytes, keys.slh.publicKey)) {
      throw new Error('Seal self-check failed. Nothing was sent.');
    }

    return res.status(200).json({
      configured: true,
      manifest,
      manifestHash,
      digest,
      launcher: cfg.launcher,
      registry: cfg.registry,
      expectedToken,
      clankerCalldata,
      valueWei: value.toString(),
      deadline: deadline.toString(),
      nonce: nonce.toString(),
      keyVersion: cfg.keyVersion,
      mlSignature: bytesToHex(mlSignature),
      slhSignature: bytesToHex(slhSignature),
      mlPublicKey: bytesToHex(keys.ml.publicKey),
      slhPublicKey: bytesToHex(keys.slh.publicKey),
    });
  } catch (e) {
    return res.status(502).json({ error: 'Seal failed, nothing was sent: ' + String(e.message || e).slice(0, 300) });
  }
}
