// api-index-operational.mjs â€” ISOLATED Option C Vercel backend integration candidate.
// NOT DEPLOYED. Derived strictly from D:\SentinelAudit-github-publish\api\index.mjs (commit 8580b49).
// Preserves ALL existing security controls verbatim:
//   - EDGE_KEY timing-safe check, exact Origin, Host allowlist, x-forwarded-proto, no Authorization
//   - SA_HOSTING_ENABLED === '1', verified Neon location, hosted-pg.mjs, sa_policy owner pins
//   - Global 8kb JSON body limit for every existing route
// Adds owner-only Option C routes (all CAP_* flags default to DISABLED):
//   - GET  /api/capabilities
//   - POST /api/static/analyze  (route-scoped 280kb JSON envelope)
//   - POST /api/reports/import  (route-scoped 160kb JSON envelope)
import { rateLimit } from 'express-rate-limit';
import express from 'express';
import helmet from 'helmet';
import { timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import { installAccess } from '../access.mjs';
import { createOperationalRouter } from '../operational/operational-routes.mjs';
import { createWorkerRouter } from '../operational/worker-routes.mjs';
import { createPostgresWorkerStore } from '../operational/worker-store.mjs';
import { createPostgresInputStore } from '../operational/worker-input-store.mjs';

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

function readHostSessionCookie(req) {
  const values = (req.headers.cookie || '').split(/;\s*/).filter((v) => v.startsWith('__Host-sa='));
  const value = values[0]?.slice('__Host-sa='.length);
  return values.length === 1 && /^[a-f0-9]{64}$/.test(value || '') ? value : null;
}

let initPromise = null;
let ready = null;

async function ensureInitialized() {
  if (ready) return ready;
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
      DB_MAX_CONNECTIONS: '5',
    });

    const { default: api } = await import('../release/apps/api/dist/app.js');
    const db = await import('../release/apps/api/dist/db/index.js');
    const { hashSessionToken } = await import('../release/apps/api/dist/auth/crypto.js');
    await db.ensureDatabaseReady();
    const adapter = db.getDatabaseAdapter();
    const pins = await adapter.get('SELECT owner_id,owner_email,owner_sub FROM sa_policy WHERE singleton');
    if (!pins || pins.owner_id !== env.OWNER_ID || pins.owner_email !== env.OWNER_EMAIL || pins.owner_sub !== env.OWNER_GOOGLE_SUB) {
      throw Error('Missing owner provisioning');
    }

    // Fail-closed owner-only session resolver matching access.mjs lock() + account() semantics
    const resolveSession = async (req) => {
      const token = readHostSessionCookie(req);
      delete req.headers.cookie;
      if (!token) return null;
      return adapter.transaction(async (tx) => {
        if (env.SA_HOSTING_ENABLED !== '1') throw Error('Hosting disabled');
        const p = await tx.get(
          'SELECT owner_id,owner_email,owner_sub,mode,expires,expires>clock_timestamp() AS live FROM sa_policy WHERE singleton FOR UPDATE'
        );
        if (!p || p.owner_id !== env.OWNER_ID || p.owner_email !== env.OWNER_EMAIL || p.owner_sub !== env.OWNER_GOOGLE_SUB) {
          throw Error('Owner pin mismatch');
        }
        const u = await tx.get(
          'SELECT u.id,u.email,u.role,m.google_sub,m.suspended,m.allowed FROM sessions s JOIN users u ON u.id=s.user_id JOIN sa_members m ON m.uid=u.id AND m.email=u.email WHERE s.token_hash=? AND s.expires_at>clock_timestamp() AND m.verified IS NOT NULL',
          [hashSessionToken(token)]
        );
        if (!u || u.role !== 'auditor') return null;
        const isOwner = u.id === env.OWNER_ID && u.google_sub === env.OWNER_GOOGLE_SUB;
        if ((u.id === env.OWNER_ID || u.google_sub === env.OWNER_GOOGLE_SUB) && !isOwner) return null;
        const isPub = p.mode === 'public' && (p.expires === null || p.live === true);
        if (!isOwner && (u.suspended || !(u.allowed === true || isPub))) return null;
        return { id: u.id, isOwner };
      });
    };

    const workerStore = createPostgresWorkerStore(adapter);
    const inputStore = createPostgresInputStore(adapter);

    const operationalRouter = createOperationalRouter({
      env,
      allowedOrigin: env.SITE,
      resolveSession,
      getWorkerStatus: () => workerStore.getLatestStatus(),
      workerStore,
      inputStore,
    });

    const workerRouter = createWorkerRouter({
      env,
      allowedOrigin: env.SITE,
      resolveSession,
      workerKey: env.WORKER_HMAC_KEY || '',
      store: workerStore,
      inputStore,
    });

    // Build existing routes inside an isolated Router (unchanged from commit 8580b49)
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

    ready = { operationalRouter, workerRouter, router };
    return ready;
  })().catch((err) => {
    initPromise = null;
    throw err;
  });
  return initPromise;
}

const app = express();
app.disable('x-powered-by');
app.use(helmet());

const reads = /^\/api\/(?:health|config|auth\/me|user\/quota|capabilities|access\/panel|worker\/(?:status|jobs(?:\/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}(?:\/input)?)?)|audits(?:\/[a-f0-9-]{36}(?:\/(?:inspection|findings|report|reports(?:\/[a-f0-9-]{36}\/download)?))?)?)$/;
const writes = /^\/api\/(?:access\/(?:challenge|google)|auth\/logout|static\/analyze|reports\/import|passive-check|assessments\/run|worker\/(?:heartbeat|jobs(?:\/next|\/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\/result)?)|audits(?:\/[a-f0-9-]{36}\/reports)?)$/;
const deletes = /^\/api\/(?:audits\/[a-f0-9-]{36}|worker\/jobs\/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\/input)$/;
const operationalPaths = new Set(['/api/capabilities', '/api/static/analyze', '/api/reports/import', '/api/passive-check', '/api/assessments/run']);
const isWorkerPath = (p) => p.startsWith('/api/worker/');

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
        req.method === 'POST' && writes.test(p) && (p === '/api/auth/logout' || req.is('application/json')) ||
        req.method === 'DELETE' && deletes.test(p))) {
    return res.sendStatus(404);
  }
  delete req.headers['x-sa-edge'];
  delete req.headers.forwarded;
  const clientIp = req.get('x-sa-client') || '';
  if (!isIP(clientIp)) return res.sendStatus(403);
  req.headers['x-forwarded-for'] = clientIp;
  next();
});
app.set('trust proxy', 1);
app.use(rateLimit({ limit: 120, windowMs: 900000, standardHeaders: true, legacyHeaders: false }));

// Mount operational routes BEFORE the global 8kb JSON parser so route-scoped 280kb / 160kb limits apply
// strictly to /api/static/analyze and /api/reports/import. Every other route still parses/rejects >8kb
// JSON BEFORE calling ensureInitialized() (matching live api/index.mjs).
const globalJson = express.json({ limit: '8kb', inflate: false });
app.use(async (req, res, next) => {
  const dispatch = async () => {
    const { operationalRouter, workerRouter, router } = await ensureInitialized();
    if (operationalPaths.has(req.path)) return operationalRouter(req, res, next);
    if (isWorkerPath(req.path)) return workerRouter(req, res, next);
    return router(req, res, next);
  };
  const onInitFail = (err) => {
    console.error('INIT_FAIL:', err?.code || 'ERR', String(err?.message || '').slice(0, 120));
    return res.status(503).json({ error: 'Service unavailable' });
  };
  if (operationalPaths.has(req.path) || isWorkerPath(req.path)) {
    return dispatch().catch(onInitFail);
  }
  return globalJson(req, res, (err) => {
    if (err) return next(err);
    return dispatch().catch(onInitFail);
  });
});

// Top-level error handler catches malformed / >8kb JSON even before DB init completes
app.use((_err, _req, res, _next) => {
  if (res.headersSent) res.destroy();
  else res.status(400).json({ error: 'Request unavailable' });
});

export default app;
