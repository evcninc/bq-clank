// GET /api/status — public BQ CLANK configuration. No secrets: only
// contract addresses, the protocol public keys and readiness flags.
import { config } from './_bq.js';

export default function handler(req, res) {
  if (req.method !== 'GET') return res.status(405).json({ error: 'GET only' });
  res.setHeader('cache-control', 'public, s-maxage=30, stale-while-revalidate=60');
  return res.status(200).json(config());
}
