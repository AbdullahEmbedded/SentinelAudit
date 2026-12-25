// functions-api-path-worker.js — ISOLATED Option C Cloudflare Pages Function with worker routes.
// NOT DEPLOYED. Preserves exact API_ORIGIN, exact SITE, EDGE_KEY, cookie rules, and no-store headers.
// Adds strict method-locked allowlists for outbound HMAC worker routes and owner job endpoints.
const OPERATIONAL_GET = new Set(['/api/capabilities', '/api/worker/status']);
const OPERATIONAL_POST = new Set([
  '/api/static/analyze',
  '/api/reports/import',
  '/api/passive-check',
  '/api/assessments/run',
  '/api/worker/heartbeat',
  '/api/worker/jobs/next',
]);
const WORKER_JOB_GET_RE = /^\/api\/worker\/jobs\/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const WORKER_JOB_INPUT_RE = /^\/api\/worker\/jobs\/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\/input$/i;
const WORKER_JOB_RESULT_POST_RE = /^\/api\/worker\/jobs\/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\/result$/i;

export async function onRequest({ request: r, env }) {
  const url = new URL(r.url), fail = () => new Response(null, { status: 403, headers: { 'Cache-Control': 'no-store' } });
  if (!env.SITE || url.origin !== env.SITE || !/^https:\/\/[a-z0-9-]+\.pages\.dev$/.test(env.SITE) ||
      env.API_ORIGIN !== 'https://sentinel-audit-umber.vercel.app' ||
      !/^[a-f0-9]{64}$/.test(env.EDGE_KEY || '') || !/^\/api\/[a-zA-Z0-9/-]+$/.test(url.pathname) ||
      url.search.length > 512 || !['GET', 'POST', 'DELETE'].includes(r.method) ||
      (r.method !== 'GET' && r.headers.get('origin') !== url.origin) ||
      !r.headers.get('cf-connecting-ip') || r.headers.has('authorization')) return fail();

  // Explicit method locks for operational and worker endpoints
  if (url.pathname === '/api/worker/jobs' && r.method !== 'GET' && r.method !== 'POST') return fail();
  if (OPERATIONAL_GET.has(url.pathname) && r.method !== 'GET') return fail();
  if (OPERATIONAL_POST.has(url.pathname) && r.method !== 'POST') return fail();
  if (WORKER_JOB_GET_RE.test(url.pathname) && r.method !== 'GET') return fail();
  if (WORKER_JOB_INPUT_RE.test(url.pathname) && r.method !== 'GET' && r.method !== 'DELETE') return fail();
  if (WORKER_JOB_RESULT_POST_RE.test(url.pathname) && r.method !== 'POST') return fail();

  const h = new Headers({ 'X-SA-Edge': env.EDGE_KEY, 'X-SA-Client': r.headers.get('cf-connecting-ip'), 'Origin': url.origin });
  // Forward ONLY the 3 HMAC worker auth headers (never arbitrary headers)
  for (const wk of ['x-sa-worker-ts', 'x-sa-worker-nonce', 'x-sa-worker-sig']) {
    if (r.headers.has(wk)) h.set(wk, r.headers.get(wk));
  }
  const cookie = (r.headers.get('cookie') || '').split(/;\s*/).filter((x) => /^__Host-(?:sa|gis-[a-f0-9]{64})=[a-f0-9]{64}$/.test(x));
  if (cookie.length !== new Set(cookie.map((x) => x.split('=')[0])).size) return fail();
  const chosen = cookie.filter((x) => x.startsWith('__Host-sa=') ||
    (url.pathname === '/api/access/google' && x.startsWith('__Host-gis-' + r.headers.get('x-sa-challenge') + '=')));
  if (chosen.length) h.set('Cookie', chosen.join('; '));
  if (url.pathname.startsWith('/api/access/') && !['/api/access/challenge', '/api/access/google', '/api/access/panel'].includes(url.pathname)) return fail();
  if (r.method === 'POST') {
    if (url.pathname !== '/api/auth/logout' && !/^application\/json(?:;|$)/i.test(r.headers.get('content-type') || '')) return fail();
    h.set('Content-Type', 'application/json');
  }
  try {
    const a = await fetch(env.API_ORIGIN + url.pathname + url.search, { method: r.method, headers: h, body: r.body, redirect: 'manual', cache: 'no-store' });
    if (a.status >= 300 && a.status < 400) return fail();
    const out = new Headers({ 'Cache-Control': 'private, no-store', 'X-Content-Type-Options': 'nosniff', 'Cross-Origin-Resource-Policy': 'same-origin' });
    for (const key of ['content-type', 'content-disposition', 'retry-after']) if (a.headers.has(key)) out.set(key, a.headers.get(key));
    const set = a.headers.get('set-cookie');
    const expected = url.pathname === '/api/access/challenge' ? /^__Host-gis-[a-f0-9]{64}=[a-f0-9]{64};/.test(set || '') ? '__Host-gis-' : null :
      ['/api/access/google', '/api/auth/logout'].includes(url.pathname) ? '__Host-sa=' : null;
    if (expected && set?.startsWith(expected) && /;\s*Secure(?:;|$)/i.test(set) && /;\s*HttpOnly(?:;|$)/i.test(set) && /;\s*SameSite=Strict(?:;|$)/i.test(set)) out.set('Set-Cookie', set);
    return new Response(a.body, { status: a.status, headers: out });
  } catch { return new Response(null, { status: 503, headers: { 'Cache-Control': 'no-store' } }); }
}
