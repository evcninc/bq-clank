// BQ CLANK shared server config. Secrets come from Vercel env only —
// never from chat, the browser, or this repo.
//   BQ_LAUNCHER_ADDRESS        deployed BQClankerLauncher (Base)
//   BQ_REGISTRY_ADDRESS        deployed BQRegistry (Base)
//   BQ_MLDSA65_SECRET_KEY_HEX  4,032-byte ML-DSA-65 secret key (or seed below)
//   BQ_MLDSA65_SEED_HEX        32-byte seed the ML-DSA-65 keypair derives from
//   BQ_SLHDSA_SECRET_KEY_HEX   64-byte SLH-DSA-SHA2-128s secret key
//   BQ_SLHDSA_SEED_HEX         48-byte seed the SLH-DSA keypair derives from
//   BQ_KEY_VERSION             protocol key version (default 0)
//   PINATA_JWT                 optional, pins uploaded token logos to IPFS
//   BASE_RPC_URL               optional custom Base RPC
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { createPublicClient, fallback, http, isAddress } from 'viem';
import { base } from 'viem/chains';

export const DOMAIN = 'BQCLANK.ClankerV5.Launcher.v1';
export const CLANKER_FACTORY = '0x572e88D3cD7f23E4241EB6ceDD96667271bF09A0';
export const DIVIDEND_MIN_HOLDING = 10000n * 10n ** 18n; // 10,000 tokens

export function baseTransport() {
  const urls = [
    process.env.BASE_RPC_URL,
    'https://base-rpc.publicnode.com',
    'https://base.llamarpc.com',
    'https://mainnet.base.org',
  ].filter((u, i, a) => u && a.indexOf(u) === i);
  return fallback(
    urls.map(url => http(url, { batch: false, retryCount: 3, retryDelay: 800, timeout: 20_000 })),
    { rank: false, retryCount: 2, retryDelay: 800 },
  );
}

export function publicClient() {
  return createPublicClient({ chain: base, transport: baseTransport(), pollingInterval: 2000 });
}

function hexToBytes(hex) {
  if (!hex || typeof hex !== 'string') return null;
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2) return null;
  return Uint8Array.from(Buffer.from(clean, 'hex'));
}

export function bytesToHex(bytes) {
  return '0x' + Buffer.from(bytes).toString('hex');
}

// Load the protocol dual-PQ keypair from env. Returns null when not
// configured — the seal endpoint then fails closed instead of inventing
// a seal. Public keys are derived, never stored separately.
export function protocolKeys() {
  let ml = null;
  const mlSecret = hexToBytes(process.env.BQ_MLDSA65_SECRET_KEY_HEX);
  const mlSeed = hexToBytes(process.env.BQ_MLDSA65_SEED_HEX);
  if (mlSecret && mlSecret.length === ml_dsa65.lengths.secretKey) {
    ml = { secretKey: mlSecret, publicKey: ml_dsa65.getPublicKey(mlSecret) };
  } else if (mlSeed && mlSeed.length === 32) {
    ml = ml_dsa65.keygen(mlSeed);
  }
  let slh = null;
  const slhSecret = hexToBytes(process.env.BQ_SLHDSA_SECRET_KEY_HEX);
  const slhSeed = hexToBytes(process.env.BQ_SLHDSA_SEED_HEX);
  if (slhSecret && slhSecret.length === slh_dsa_sha2_128s.lengths.secretKey) {
    slh = { secretKey: slhSecret, publicKey: slh_dsa_sha2_128s.getPublicKey(slhSecret) };
  } else if (slhSeed && slhSeed.length === 48) {
    slh = slh_dsa_sha2_128s.keygen(slhSeed);
  }
  if (!ml || !slh) return null;
  return { ml, slh };
}

export function config() {
  const launcher = process.env.BQ_LAUNCHER_ADDRESS || '';
  const registry = process.env.BQ_REGISTRY_ADDRESS || '';
  const keys = protocolKeys();
  return {
    chainId: 8453,
    domain: DOMAIN,
    clankerFactory: CLANKER_FACTORY,
    launcher: isAddress(launcher) ? launcher : null,
    registry: isAddress(registry) ? registry : null,
    registries: [
      ...(isAddress(registry) ? [{ address: registry, deployBlock: process.env.BQ_REGISTRY_DEPLOY_BLOCK || null }] : []),
      // Launcher v1 registry (dev-buy output stuck in v1 launcher; v2 replaces it).
      // Kept readable forever so v1 BQ-Sealed tokens stay verified.
      ...(registry.toLowerCase() !== '0x9cde0037c06f22ca8b3d4064b6cae9086e0c3b16'
        ? [{ address: '0x9cde0037c06f22ca8b3d4064b6cae9086e0c3b16', deployBlock: '75978286' }] : []),
    ],
    launcherV2: process.env.BQ_LAUNCHER_V2 === '1',
    keyVersion: Number(process.env.BQ_KEY_VERSION || 0),
    sealConfigured: !!keys,
    mlPublicKey: keys ? bytesToHex(keys.ml.publicKey) : null,
    slhPublicKey: keys ? bytesToHex(keys.slh.publicKey) : null,
    launchReady: !!(isAddress(launcher) && isAddress(registry) && keys),
  };
}

export const LAUNCHER_ABI = [
  {
    type: 'function', name: 'nonceOf', stateMutability: 'view',
    inputs: [{ name: 'creator', type: 'address' }],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function', name: 'launch', stateMutability: 'payable',
    inputs: [
      { name: 'expectedToken', type: 'address' },
      { name: 'manifestHash', type: 'bytes32' },
      { name: 'clankerCalldata', type: 'bytes' },
      { name: 'deadline', type: 'uint256' },
      { name: 'mlSignature', type: 'bytes' },
      { name: 'slhSignature', type: 'bytes' },
    ],
    outputs: [{ name: '', type: 'bytes' }],
  },
];
