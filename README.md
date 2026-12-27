# BQ CLANK

Dual post-quantum sealed Clanker v5 launches on Base — the same working
model as pqclank.com, under the BQ CLANK name.

Tokens are ordinary Clanker v5 tax tokens (`clanker_tax`, Uniswap v4 pool,
ETH pair, 1B supply, tax 1%–10%, holder dividends or creator fees). The
difference is the launch path: before Clanker creates the token, the BQ
launcher contract verifies **two** post-quantum signatures over the exact
launch manifest and calldata — ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128s
(FIPS 205). Miss either one and it reverts.

## Pieces

| Piece | What |
|---|---|
| `index.html` / `preview.html` | Markets · Launch · Verify · Docs. Wallet picker (EIP-6963), Base switch, live Clanker v5 markets, launch form with live preview, seal-package checker in-browser. |
| `api/status.js` | Public config: launcher/registry addresses, protocol public keys, readiness. No secrets. |
| `api/markets.js` | Fresh Clanker v5 markets proxy with two filters: All Clanker v5 and BQ-Sealed (BQ CLANK). Sealed rows come only from BQRegistry records, never from token names. |
| `api/seal.js` | The gate, server side: builds the exact Clanker v5 deploy tx (launcher as caller), hashes manifest + calldata + value + deadline + nonce, seals the digest with both protocol keys. Fail-closed without env. |
| `contracts/` | `BQClankerLauncher` + `BQRegistry` + `BQMLDSA65Verifier`/`BQMLDSA65Kernel` (ML-DSA-65 register/verify wrapper built on solidity-pqc's core) + SLH-DSA verifier, Hardhat tests (20/20 local, incl. real ML+SLH signatures). See `contracts/README.md`. |
| `scripts/keygen.mjs` | Generates protocol Key v0 seeds into `.env.local` (0600). Prints public keys only. |

## Launch flow

1. User fills the form and connects a Base wallet.
2. `POST /api/seal` builds the Clanker v5 deploy transaction with the
   launcher as caller (salt/address prediction matches on-chain execution),
   then seals `keccak256(abi.encode(domain, chainId, launcher, creator,
   expectedToken, manifestHash, keccak256(calldata), value, deadline,
   nonce))` with ML-DSA-65 **and** SLH-DSA-SHA2-128s.
3. The user's wallet sends one transaction to
   `BQClankerLauncher.launch(expectedToken, manifestHash, clankerCalldata,
   deadline, mlSignature, slhSignature)` with the dev-buy ETH as value.
4. The launcher verifies both seals on-chain, forwards the exact calldata
   to the Clanker v5 factory `0x572e88D3cD7f23E4241EB6ceDD96667271bF09A0`,
   and records the launch in `BQRegistry`.
5. Verify page reads the registry record for any token address.

Seals expire after 10 minutes and bind every field — changing name, tax,
routing, wallet or dev buy after sealing invalidates the seal.

## Going live (EL steps, in order)

1. Open `/deploy.html` on the deployed site. It generates Key v0 in EL's
   browser, forces a backup `.env` download before any deploy button
   unlocks, and never stores seeds in local storage. Back the file up
   offline; never paste seeds in chat. (`scripts/keygen.mjs` remains the
   local alternative — use one key only.)
2. Sign the nine contract steps on `/deploy.html` in order (Keccak helper → ML-DSA-65
   kernel → ML-DSA-65 wrapper → SLH-DSA verifier → registry → register ML key →
   register SLH key → launcher → `setLauncher`). Registration is split out
   because smart-account wallets reject the old single ~16.25M-gas launcher
   deployment before broadcast. The ML-DSA-65 register/verify wrapper is built and
   tested locally and on a Base fork (deploy + register + verify only —
   no token was launched in testing, and none should be until EL gives a
   separate order). Contracts are NOT deployed yet and have had no
   external audit; verifiers are unaudited research code, so do not
   deploy to mainnet without EL's explicit confirmation and an audit
   decision. Deployment itself creates no token.
3. Set Vercel env: `BQ_LAUNCHER_ADDRESS`, `BQ_REGISTRY_ADDRESS`,
   `BQ_MLDSA65_SEED_HEX`, `BQ_SLHDSA_SEED_HEX`, `BQ_KEY_VERSION=0`,
   optional `PINATA_JWT` (logo pinning), optional `BASE_RPC_URL`, and
   `BQ_REGISTRY_DEPLOY_BLOCK` so Markets can list every BQ-Sealed launch
   from registry `Recorded` events.
4. Deploy the site (Vercel, Framework Preset: Other). `/api/status` then
   reports `launchReady: true` and the Launch page goes live.
5. Token launch is a separate EL order after deployment. EL's standing
   requirements for that later launch: description and website must be
   filled and readable on Clanker, first buy 0.001 ETH. Verify the token
   on the Verify page and Clanker before posting. Check wallet activity
   before any retry — a second launch creates a second token.

Until step 4, the site is honest about it: Markets read live Clanker data,
Launch prepares the form and can generate a clearly-labelled local TEST
seal (ephemeral browser keys) to prove the dual-PQ flow, and Verify checks
seal packages in-browser. No real launch is sent.

## Honest limits

- The seal proves launch provenance, not quantum-proof trading. After
  launch, transfers/trading/wallets are ordinary Base ECDSA.
- Seals are issued under the protocol Key v0 — users trust the operator to
  seal only valid manifests; seals are publicly verifiable.
- Launch gas is high (~8–9M) because both PQ verifications run in EVM
  contracts; Base has no native PQ precompile yet.
- Key rotation means a new launcher **and** a new registry (set-once).
