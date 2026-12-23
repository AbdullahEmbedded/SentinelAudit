// Same-origin Cloudflare Pages Function proxy with exact Vercel API_ORIGIN and method-locked Option C allowlist:
//   - GET  /api/capabilities
//   - POST /api/static/analyze
//   - POST /api/reports/import
//   - POST /api/passive-check
const OPERATIONAL_GET = new Set(['/api/capabilities']);
const OPERATIONAL_POST = new Set(['/api/static/analyze', '/api/reports/import', '/api/passive-check']);

export async function onRequest({ request: r, env }) {
  const url = new URL(r.url), fail = () => new Response(null, { status: 403, headers: { 'Cache-Control': 'no-store' } });
  if (!env.SITE || url.origin !== env.SITE || !/^https:\/\/[a-z0-9-]+\.pages\.dev$/.test(env.SITE) ||
      env.API_ORIGIN !== 'https://sentinel-audit-umber.vercel.app' ||
      !/^[a-f0-9]{64}$/.test(env.EDGE_KEY || '') || !/^\/api\/[a-zA-Z0-9/-]+$/.test(url.pathname) ||
      url.search.length > 512 || !['GET', 'POST', 'DELETE'].includes(r.method) ||
      (r.method !== 'GET' && r.headers.get('origin') !== url.origin) ||
      !r.headers.get('cf-connecting-ip') || r.headers.has('authorization')) return fail();

  // Explicit guard on Option C paths: only permit exact method + path combinations
  if (OPERATIONAL_GET.has(url.pathname) && r.method !== 'GET') return fail();
  if (OPERATIONAL_POST.has(url.pathname) && r.method !== 'POST') return fail();

  const h = new Headers({ 'X-SA-Edge': env.EDGE_KEY, 'X-SA-Client': r.headers.get('cf-connecting-ip'), 'Origin': url.origin });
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
