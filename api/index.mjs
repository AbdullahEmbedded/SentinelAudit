// api/index.mjs — Separate Vercel Hobby serverless adapter for GOOGLE65 backend.
// Preserves ALL server.mjs security controls verbatim without modifying candidates/google-65.
// Fixes all 3 IR1 items: EDGE_KEY length guard, top-level error handler, atomic router swap.
import { rateLimit } from 'express-rate-limit';
import express from 'express';
import helmet from 'helmet';
import { timingSafeEqual } from 'node:crypto';
import { installAccess } from '../access.mjs';

const env = process.env;

function verifiedLocation() {
  try {
    const u = new URL(env.DATABASE_URL);
    if (!/^ep-[a-z0-9-]+(?:\.[a-z0-9-]+)+\.neon\.tech$/.test(u.hostname) ||
        u.hostname.includes('-pooler.') || u.hostname !== env.APPROVED_DB_HOST ||
        !/^[a-z_][a-z0-9_]{0,62}$/.test(u.username) || u.username !== env.APPROVED_DB_USER ||
        !/^\/[a-z_][a-z0-9_]{0,62}$/.test(u.pathname) || u.pathname.slice(1) !== env.APPROVED_DB_NAME ||
        !u.password || (u.port && u.port !== '5432') || u.search || u.hash ||
        !/^postgresql:\/\/[a-z0-9_]+:(?:[A-Za-z0-9._~-]|%[0-9a-fA-F]{2})+@[a-z0-9.-]+(?::5432)?\/[a-z0-9_]+$/.test(env.DATABASE_URL) ||
        /[\s\x00-\x1f\x7f]/.test(env.DATABASE_URL) || /[\x00-\x1f\x7f]/.test(decodeURIComponent(u.password))) {
      throw Error();
    }
    return u;
  } catch {
    throw Error('Invalid hosted database configuration');
  }
}

function getAllowedHost() {
  const h = (env.VERCEL_PROJECT_PRODUCTION_URL || env.VERCEL_URL || '').trim().toLowerCase();
  return /^[a-z0-9-]+\.vercel\.app$/.test(h) ? h : null;
}

let initPromise = null;
let readyRouter = null;

async function ensureInitialized() {
  if (readyRouter) return readyRouter;
  if (initPromise) return initPromise;
  initPromise = (async () => {
    const pg = verifiedLocation();
    const allowedHost = getAllowedHost();
    if (env.SA_HOSTING_ENABLED !== '1' || env.NODE_ENV !== 'production' || env.VERCEL !== '1' || env.SA_UNIVERSITY !== '1' ||
        !/^https:\/\/[a-z0-9-]+\.pages\.dev$/.test(env.SITE || '') ||
        !/^[a-f0-9]{64}$/.test(env.EDGE_KEY || '') || pg.protocol !== 'postgresql:' ||
        !pg.hostname.endsWith('.neon.tech') || pg.search || pg.hash ||
        !allowedHost ||
        env.BLOB_READ_WRITE_TOKEN || env.AUTH_BOOTSTRAP_SECRET || env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
      throw Error('Invalid hosted configuration');
    }
    Object.assign(env, {
      DB_TYPE: 'postgres',
      DB_SSL: 'true',
      AUTH_ENABLED: 'true',
      CORS_ORIGIN: env.SITE,
      TRUST_PROXY_HOPS: '1',
      SCAN_EXECUTION_MODE: 'durable',
      SCANNER_NETWORK_EGRESS: 'false',
      STORAGE_TYPE: 'local',
      DB_PATH: '/tmp/sentinelaudit/unused.db',
      UPLOAD_DIR: '/tmp/sentinelaudit/uploads',
      QUARANTINE_DIR: '/tmp/sentinelaudit/quarantine',
      WORKSPACES_DIR: '/tmp/sentinelaudit/workspaces',
      QUOTA_MAX_STORAGE_MB: '8',
      DB_MAX_CONNECTIONS: '3',
    });

    const { default: api } = await import('../release/apps/api/dist/app.js');
    const db = await import('../release/apps/api/dist/db/index.js');
    await db.ensureDatabaseReady();
    const adapter = db.getDatabaseAdapter();
    const pins = await adapter.get('SELECT owner_id,owner_email,owner_sub FROM sa_policy WHERE singleton');
    if (!pins || pins.owner_id !== env.OWNER_ID || pins.owner_email !== env.OWNER_EMAIL || pins.owner_sub !== env.OWNER_GOOGLE_SUB) {
      throw Error('Missing owner provisioning');
    }

    // Build routes inside an isolated Router and swap atomically to avoid duplicate layers on retry
    const router = express.Router();
    installAccess(router, adapter, env);
    router.use((req, res, next) => {
      if (req.method === 'POST' && req.path === '/api/audits') {
        const b = req.body;
        if (!b || Object.keys(b).length !== 5 || b.input_mode !== 'url_only' || b.authorization_confirmed !== true ||
            !['Library', 'Admissions', 'Student portal'].some((label) => b.project_name === 'DEMO - No real scan - ' + label) ||
            b.target_url !== 'https://campus.example.invalid' || b.scope_description !== 'Synthetic exercise only. No real scan.') {
          return res.status(400).json({ error: 'Choose a campus example.' });
        }
        const json = res.json.bind(res);
        res.json = (data) => (res.statusCode === 201 && data?.data?.status === 'created'
          ? json({ ...data, data: { ...data.data, status: 'reviewing' } })
          : json(data));
      }
      next();
    });
    router.use(api);
    readyRouter = router;
    return readyRouter;
  })().catch((err) => {
    initPromise = null;
    throw err;
  });
  return initPromise;
}

const app = express();
app.disable('x-powered-by');
app.use(helmet());

const reads = /^\/api\/(?:health|config|auth\/me|user\/quota|access\/panel|audits(?:\/[a-f0-9-]{36}(?:\/(?:inspection|findings|report|reports(?:\/[a-f0-9-]{36}\/download)?))?)?)$/;
const writes = /^\/api\/(?:access\/(?:challenge|google)|auth\/logout|audits(?:\/[a-f0-9-]{36}\/reports)?)$/;

app.use((req, res, next) => {
  res.set('Cache-Control', 'private, no-store');
  if (env.SA_HOSTING_ENABLED !== '1') return res.sendStatus(503);
  const edgeKey = env.EDGE_KEY || '';
  if (!/^[a-f0-9]{64}$/.test(edgeKey)) return res.sendStatus(503);
  const key = req.get('x-sa-edge') || '';
  const allowedHost = getAllowedHost();
  const reqHost = (req.get('host') || '').toLowerCase();
  if (!allowedHost || !/^[a-f0-9]{64}$/.test(key) ||
      !timingSafeEqual(Buffer.from(key), Buffer.from(edgeKey)) ||
      req.get('origin') !== env.SITE || reqHost !== allowedHost ||
      req.get('x-forwarded-proto') !== 'https' || req.headers.authorization || req.originalUrl.length > 1024) {
    return res.sendStatus(403);
  }
  const p = req.path;
  if (!(req.method === 'GET' && reads.test(p) ||
        req.method === 'POST' && writes.test(p) && req.is('application/json') ||
        req.method === 'DELETE' && /^\/api\/audits\/[a-f0-9-]{36}$/.test(p))) {
    return res.sendStatus(404);
  }
  delete req.headers['x-sa-edge'];
  delete req.headers.forwarded;
  req.headers['x-forwarded-for'] = req.get('x-sa-client');
  next();
});
app.set('trust proxy', 1);
app.use(rateLimit({ limit: 120, windowMs: 900000, standardHeaders: true, legacyHeaders: false }));
app.use(express.json({ limit: '8kb', inflate: false }));
app.use(async (req, res, next) => {
  try {
    const router = await ensureInitialized();
    return router(req, res, next);
  } catch (err) {
    console.error('INIT_FAIL:', err?.code || 'ERR', String(err?.message || '').slice(0, 120));
    return res.status(503).json({ error: 'Service unavailable' });
  }
});
// Top-level error handler catches malformed / >8kb JSON even before DB init completes
app.use((_err, _req, res, _next) => {
  if (res.headersSent) res.destroy();
  else res.status(400).json({ error: 'Request unavailable' });
});

export default app;
