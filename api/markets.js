// GET /api/markets — fresh Clanker v5 launches on Base plus the BQ-Sealed
// subset. "All Clanker v5" comes from the public Clanker indexer (the browser
// cannot read it directly: no CORS). "BQ-Sealed (BQ CLANK)" is never guessed
// from a token name: a row is sealed only when the deployed BQRegistry has a
// record for that exact token address. Until the registry is deployed the
// sealed list is honestly empty.
//
// Optional env:
//   BQ_REGISTRY_ADDRESS       deployed BQRegistry (also used by /api/status)
//   BQ_REGISTRY_DEPLOY_BLOCK  registry deployment block; enables scanning all
//                             Recorded events so older BQ launches stay listed
//                             after they leave the fresh Clanker feed.
import { isAddress } from 'viem';
import { config, publicClient } from './_bq.js';

const REGISTRY_ABI = [
  {
    type: 'function',
    name: 'getRecord',
    stateMutability: 'view',
    inputs: [{ name: 'token', type: 'address' }],
    outputs: [{
      name: '',
      type: 'tuple',
      components: [
        { name: 'creator', type: 'address' },
        { name: 'manifestHash', type: 'bytes32' },
        { name: 'digest', type: 'bytes32' },
        { name: 'timestamp', type: 'uint64' },
        { name: 'keyVersion', type: 'uint64' },
        { name: 'exists', type: 'bool' },
      ],
    }],
  },
  {
    type: 'event',
    name: 'Recorded',
    inputs: [
      { name: 'token', type: 'address', indexed: true },
      { name: 'creator', type: 'address', indexed: true },
      { name: 'manifestHash', type: 'bytes32', indexed: false },
      { name: 'digest', type: 'bytes32', indexed: false },
      { name: 'keyVersion', type: 'uint64', indexed: false },
    ],
  },
];

async function fetchJson(url) {
  const r = await fetch(url, {
    headers: { accept: 'application/json' },
    signal: AbortSignal.timeout(12000),
  });
  if (!r.ok) throw new Error('upstream ' + r.status);
  return r.json();
}

function mapToken(t) {
  const m = (t.related && t.related.market) || {};
  const tax = (t.extensions && t.extensions.tax) || {};
  const fees = tax.fees || {};
  const split = tax.split || {};
  const pct = v => v != null && isFinite(Number(v)) ? Number(v) / 1000000 : null;
  return {
    name: t.name || '',
    symbol: t.symbol || '',
    token: t.contract_address || t.token || t.address || '',
    image: t.img_url
      ? (String(t.img_url).startsWith('ipfs://')
        ? 'https://gateway.pinata.cloud/ipfs/' + String(t.img_url).slice(7)
        : t.img_url)
      : null,
    type: t.type || null,
    createdAt: t.created_at || t.deployed_at || null,
    volume24h: m.volume24h != null ? Number(m.volume24h) : null,
    mcapUsd: m.marketCap != null ? Number(m.marketCap) : null,
    priceUsd: m.priceUsd != null ? Number(m.priceUsd) : (t.priceUsd != null ? Number(t.priceUsd) : null),
    priceChange24h: m.priceChangePercent24h != null ? Number(m.priceChangePercent24h) : null,
    holders: m.holders != null ? Number(m.holders) : (t.holders != null ? Number(t.holders) : null),
    liquidityUsd: m.liquidityUsd != null ? Number(m.liquidityUsd) : null,
    creator: t.admin || null,
    msgSender: t.msg_sender || null,
    poolAddress: t.pool_address || null,
    pair: t.pair || (t.pair_asset && t.pair_asset.symbol) || 'ETH',
    factory: t.factory_address || null,
    hook: tax.hook || null,
    buyTax: pct(fees.buyTaxRate),
    sellTax: pct(fees.sellTaxRate),
    taxRoute: split.dividendAllocationShare > 0 ? 'holder dividends'
      : split.creatorAllocationShare > 0 ? 'creator fees' : null,
    description: t.description || (t.metadata && t.metadata.description) || '',
    txHash: t.tx_hash || null,
    bqSealed: false,
  };
}

function newestFirst(rows) {
  return rows.sort((a, b) => Date.parse(b.createdAt || 0) - Date.parse(a.createdAt || 0));
}

async function fetchFreshRows() {
  // Clanker caps limit at 20; read two fresh pages so filtering to the v5 tax
  // family still leaves a full All Clanker v5 list.
  const pages = await Promise.all([0, 20].map(offset => fetchJson(
    'https://www.clanker.world/api/tokens?sort=desc&limit=20&offset=' + offset
      + '&chainId=8453&includeMarket=true',
  )));
  let rows = pages.flatMap(j => j.data || []).map(mapToken).filter(t => isAddress(t.token));
  rows = [...new Map(rows.map(t => [t.token.toLowerCase(), t])).values()];
  if (rows.some(t => t.type)) {
    const tax = rows.filter(t => t.type === 'clanker_tax');
    if (tax.length) rows = tax;
  }
  return newestFirst(rows).slice(0, 20);
}

async function fetchTokenRow(address) {
  const url = 'https://www.clanker.world/api/tokens?q=' + encodeURIComponent(address)
    + '&chainId=8453&includeMarket=true';
  const j = await fetchJson(url);
  return (j.data || [])
    .map(mapToken)
    .find(t => t.token.toLowerCase() === address.toLowerCase()) || null;
}

async function registryRecord(client, registry, token) {
  try {
    const record = await client.readContract({
      address: registry,
      abi: REGISTRY_ABI,
      functionName: 'getRecord',
      args: [token],
    });
    return record && record.exists ? record : null;
  } catch {
    return null;
  }
}

async function scanRegistryRecords(client, registry, deployBlockRaw) {
  if (!deployBlockRaw || !/^\d+$/.test(deployBlockRaw)) return null;

  const fromBlock = BigInt(deployBlockRaw);
  const latest = await client.getBlockNumber();
  if (fromBlock > latest) return [];

  const chunkSize = 100000n;
  const maxChunks = 250;
  const records = [];
  let chunks = 0;
  for (let start = fromBlock; start <= latest && chunks < maxChunks; start += chunkSize, chunks++) {
    const end = start + chunkSize - 1n > latest ? latest : start + chunkSize - 1n;
    const logs = await client.getLogs({
      address: registry,
      event: REGISTRY_ABI[1],
      fromBlock: start,
      toBlock: end,
    });
    for (const log of logs) {
      if (log.args && isAddress(log.args.token)) {
        records.push({
          token: log.args.token,
          creator: log.args.creator || null,
          keyVersion: log.args.keyVersion != null ? Number(log.args.keyVersion) : null,
          blockNumber: log.blockNumber != null ? log.blockNumber.toString() : null,
        });
      }
    }
  }
  return records;
}

async function buildSealedRows(rows, registry) {
  const registries = config().registries || (registry ? [{ address: registry, deployBlock: process.env.BQ_REGISTRY_DEPLOY_BLOCK }] : []);
  if (!registries.length) return { sealedRows: [], sealedCount: 0, registryLive: false };

  const client = publicClient();
  const byAddress = new Map(rows.map(t => [t.token.toLowerCase(), t]));

  try {
    let records = null;
    for (const r of registries) {
      const part = await scanRegistryRecords(client, r.address, r.deployBlock);
      if (part) records = (records || []).concat(part);
    }
    if (records) {
      const unique = [...new Map(records.map(r => [r.token.toLowerCase(), r])).values()];
      const latestRecords = unique.slice(-20).reverse();
      const sealedRows = [];
      for (const record of latestRecords) {
        let row = byAddress.get(record.token.toLowerCase());
        if (!row) {
          try { row = await fetchTokenRow(record.token); } catch { row = null; }
        }
        if (!row) {
          row = {
            name: 'BQ-Sealed launch',
            symbol: 'BQ',
            token: record.token,
            image: null,
            type: 'clanker_tax',
            createdAt: null,
            volume24h: null,
            mcapUsd: null,
            priceUsd: null,
            priceChange24h: null,
            holders: null,
            bqSealed: false,
          };
        }
        sealedRows.push({
          ...row,
          bqSealed: true,
          bqCreator: record.creator,
          bqKeyVersion: record.keyVersion,
        });
      }
      const sealedAddresses = new Set(unique.map(r => r.token.toLowerCase()));
      rows.forEach(t => { t.bqSealed = sealedAddresses.has(t.token.toLowerCase()); });
      return { sealedRows: newestFirst(sealedRows), sealedCount: unique.length, registryLive: true };
    }
  } catch {
    // Fall through to direct record checks on the fresh rows.
  }

  const checks = await Promise.all(rows.map(async t => {
    let record = null;
    for (const r of registries) { record = await registryRecord(client, r.address, t.token); if (record) break; }
    t.bqSealed = !!record;
    if (record) {
      t.bqCreator = record.creator;
      t.bqKeyVersion = Number(record.keyVersion);
      t.bqRecordedAt = new Date(Number(record.timestamp) * 1000).toISOString();
    }
    return t;
  }));
  const sealedRows = checks.filter(t => t.bqSealed);
  return { sealedRows, sealedCount: sealedRows.length, registryLive: true };
}

export default async function handler(req, res) {
  if (req.method !== 'GET') return res.status(405).json({ error: 'GET only' });
  const q = String((req.query && req.query.q) || '').trim().slice(0, 100).toLowerCase();

  try {
    const rows = await fetchFreshRows();
    const registry = config().registry;
    const { sealedRows, sealedCount, registryLive } = await buildSealedRows(rows, registry);

    if (isAddress(q) && !rows.some(t => t.token.toLowerCase() === q)) {
      try {
        const single = await fetchTokenRow(q);
        if (single) {
          let record = null;
          for (const r of (config().registries || [])) { record = await registryRecord(publicClient(), r.address, single.token); if (record) break; }
          single.bqSealed = !!record;
          rows.unshift(single);
        }
      } catch { /* detail page falls back to DexScreener */ }
    }
    const matches = t => !q || [t.name, t.symbol, t.token].join(' ').toLowerCase().includes(q);
    res.setHeader('cache-control', 'public, s-maxage=15, stale-while-revalidate=30');
    return res.status(200).json({
      rows: rows.filter(matches),
      sealedRows: sealedRows.filter(matches),
      counts: { all: rows.length, sealed: sealedCount },
      registryLive,
      source: 'clanker.world public API + BQRegistry',
      chainId: 8453,
      feed: 'fresh',
    });
  } catch (e) {
    return res.status(200).json({
      rows: [],
      sealedRows: [],
      counts: { all: 0, sealed: 0 },
      registryLive: !!config().registry,
      error: 'Market feed temporarily unavailable.',
    });
  }
}
