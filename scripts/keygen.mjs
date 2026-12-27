// Generate the BQ CLANK protocol dual-PQ keypair (Key v0).
// Seeds are written ONLY to .env.local (mode 0600, gitignored) — never
// printed, never pasted in chat. Copy them into Vercel env from that file,
// back the file up offline, then delete it from any shared machine.
// Losing the seeds means no new seals can be issued under this key version.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { randomBytes } from 'node:crypto';
import { writeFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const envPath = join(root, '.env.local');
if (existsSync(envPath) && !process.argv.includes('--force')) {
  console.error('.env.local already exists. Refusing to overwrite protocol keys. Use --force only if you mean to rotate.');
  process.exit(1);
}

const mlSeed = randomBytes(32);
const slhSeed = randomBytes(48);
const ml = ml_dsa65.keygen(mlSeed);
const slh = slh_dsa_sha2_128s.keygen(slhSeed);

const hex = b => Buffer.from(b).toString('hex');
writeFileSync(envPath, [
  '# BQ CLANK protocol keys — SECRET. Vercel env only, never commit, never paste in chat.',
  'BQ_MLDSA65_SEED_HEX=' + hex(mlSeed),
  'BQ_SLHDSA_SEED_HEX=' + hex(slhSeed),
  'BQ_KEY_VERSION=0',
  '# Fill after contract deployment:',
  'BQ_LAUNCHER_ADDRESS=',
  'BQ_REGISTRY_ADDRESS=',
  '',
].join('\n'), { mode: 0o600 });

console.log('Protocol keypair generated. Seeds saved to .env.local (0600) — not printed.');
console.log('ML-DSA-65 public key (1952 B): 0x' + hex(ml.publicKey));
console.log('SLH-DSA-SHA2-128s public key (32 B): 0x' + hex(slh.publicKey));
console.log('Next: deploy verifiers + registry + launcher with these public keys, set env in Vercel, back up .env.local offline.');
