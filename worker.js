// SealMind relay — Cloudflare Worker (single file, no build step).
//
// What it does
//   1. Proxy:  /v1/*  -> the Tinfoil router named in X-Tinfoil-Enclave-Url, adding our API key.
//              Bodies are sealed by the browser with EHBP (HPKE to the attested enclave key),
//              so this relay forwards ciphertext only. It never reads, logs or stores bodies.
//   2. Attestation relays (GET only, pass-through, the browser verifies everything itself):
//              /.well-known/tinfoil-attestation?nonce=..&enclave=host
//              /router-attestation?nonce=..[&exclude=..]
//   3. Free tier: POST /session gives a short-lived token; chat requests are counted per
//      hashed IP per UTC day (KV), FREE_DAILY per day.
//   4. Guards: allowed origins (CORS), allowed upstream hosts, blocked regions, body size cap,
//      closed mode (invite code) until the service is allowed to open, kill switch.
//
// Bindings (wrangler.toml / dashboard)
//   KV namespace  QUOTA
//   Secrets       TINFOIL_API_KEY, SESSION_SECRET, INVITE_CODE
//   Vars          see DEFAULTS below (all optional)

const DEFAULTS = {
  RELAY_ENABLED: 'true',
  ACCESS_MODE: 'closed', // 'closed' = invite code needed for /session, 'open' = public
  FREE_DAILY: '10',
  ALLOWED_ORIGINS: 'https://sealmind.tech,https://www.sealmind.tech,https://sealmind-site.pages.dev',
  UPSTREAM_HOST_SUFFIX: '.tinfoil.sh',
  UPSTREAM_DEFAULT: 'https://inference.tinfoil.sh',
  ROUTER_ATTESTATION_URL: 'https://atc.tinfoil.sh/router-attestation',
  // Draft list, to be confirmed with legal review (belum dicek final).
  BLOCKED_COUNTRIES: 'CU,IR,KP,SY',
  BLOCKED_REGIONS: 'UA-43,UA-40,UA-14,UA-09',
  MAX_BODY_BYTES: String(1024 * 1024),
  SESSION_TTL_SEC: '3600',
};

const API_PATHS = new Set(['/v1/chat/completions', '/v1/models']);
const COUNTED_PATHS = new Set(['/v1/chat/completions']);
// Request headers passed upstream. Everything else (cookies, our session token, client IP
// hints) is dropped. Authorization is replaced with our Tinfoil key.
const PASS_REQ = ['content-type', 'accept', 'ehbp-encapsulated-key', 'tinfoil-sdk', 'tinfoil-sdk-version'];
// Response headers passed back to the browser.
const PASS_RES = ['content-type', 'ehbp-response-nonce', 'tinfoil-router-host', 'cache-control'];

const enc = new TextEncoder();

function cfg(env, k) { return (env && env[k] != null && env[k] !== '') ? String(env[k]) : DEFAULTS[k]; }
function list(env, k) { return cfg(env, k).split(',').map(s => s.trim()).filter(Boolean); }

function utcDay(now = Date.now()) { return new Date(now).toISOString().slice(0, 10); }

function b64u(bytes) {
  let s = ''; const b = new Uint8Array(bytes);
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function unb64u(str) {
  const s = str.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(s + '==='.slice((s.length + 3) % 4));
  return Uint8Array.from(bin, c => c.charCodeAt(0));
}

async function hmac(secret, data) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(data)));
}
function sameBytes(a, b) {
  if (a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
// IP is never stored in clear: HMAC(secret, ip) truncated.
async function ipTag(env, ip) { return b64u((await hmac(env.SESSION_SECRET, 'ip:' + ip)).slice(0, 12)); }

async function makeToken(env, tag, now = Date.now()) {
  const payload = b64u(enc.encode(JSON.stringify({ t: tag, e: Math.floor(now / 1000) + Number(cfg(env, 'SESSION_TTL_SEC')) })));
  const sig = b64u(await hmac(env.SESSION_SECRET, 'tok:' + payload));
  return payload + '.' + sig;
}
async function readToken(env, token, tag, now = Date.now()) {
  if (!token || token.length > 512) return false;
  const [payload, sig] = token.split('.');
  if (!payload || !sig) return false;
  let ok;
  try { ok = sameBytes(unb64u(sig), await hmac(env.SESSION_SECRET, 'tok:' + payload)); } catch { return false; }
  if (!ok) return false;
  let p; try { p = JSON.parse(new TextDecoder().decode(unb64u(payload))); } catch { return false; }
  return p.t === tag && typeof p.e === 'number' && p.e * 1000 > now;
}

function corsHeaders(env, origin) {
  const h = new Headers();
  if (origin && list(env, 'ALLOWED_ORIGINS').includes(origin)) {
    h.set('Access-Control-Allow-Origin', origin);
    h.set('Vary', 'Origin');
    h.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    h.set('Access-Control-Allow-Headers', 'Authorization, Content-Type, Accept, X-Tinfoil-Enclave-Url, Ehbp-Encapsulated-Key, Tinfoil-SDK, Tinfoil-SDK-Version, X-Invite');
    h.set('Access-Control-Expose-Headers', 'Ehbp-Response-Nonce, Tinfoil-Router-Host, X-SealMind-Remaining');
    h.set('Access-Control-Max-Age', '600');
  }
  return h;
}

function json(env, origin, status, obj, extra) {
  const h = corsHeaders(env, origin);
  h.set('Content-Type', 'application/json');
  h.set('Cache-Control', 'no-store');
  if (extra) for (const [k, v] of Object.entries(extra)) h.set(k, v);
  return new Response(JSON.stringify(obj), { status, headers: h });
}

// Only https hosts under Tinfoil's domain, default port, no user info / query.
function upstreamOrigin(env, raw) {
  let u;
  try { u = new URL(raw || cfg(env, 'UPSTREAM_DEFAULT')); } catch { return null; }
  const suffix = cfg(env, 'UPSTREAM_HOST_SUFFIX');
  const host = u.hostname.toLowerCase();
  if (u.protocol !== 'https:' || u.port || u.username || u.password) return null;
  if (!(host.endsWith(suffix) && host.length > suffix.length)) return null;
  return 'https://' + host;
}
function validHost(env, host) {
  if (!host || !/^[a-z0-9.-]{1,253}$/i.test(host)) return null;
  return upstreamOrigin(env, 'https://' + host);
}

function blocked(env, cf) {
  if (!cf) return false;
  const c = String(cf.country || '').toUpperCase();
  if (list(env, 'BLOCKED_COUNTRIES').includes(c)) return true;
  const r = c && cf.regionCode ? c + '-' + String(cf.regionCode).toUpperCase() : '';
  return !!r && list(env, 'BLOCKED_REGIONS').includes(r);
}

// Counts bytes of a stream and errors once it passes the cap. Never inspects content.
function capStream(body, max) {
  let n = 0;
  return body.pipeThrough(new TransformStream({
    transform(chunk, ctl) {
      n += chunk.byteLength;
      if (n > max) ctl.error(new Error('body too large'));
      else ctl.enqueue(chunk);
    },
  }));
}

function passResponse(env, origin, up, extra) {
  const h = corsHeaders(env, origin);
  for (const k of PASS_RES) { const v = up.headers.get(k); if (v) h.set(k, v); }
  h.set('Cache-Control', 'no-store');
  if (extra) for (const [k, v] of Object.entries(extra)) h.set(k, v);
  return new Response(up.body, { status: up.status, headers: h });
}

async function useQuota(env, tag) {
  const limit = Number(cfg(env, 'FREE_DAILY'));
  const key = 'q:' + utcDay() + ':' + tag;
  const used = Number(await env.QUOTA.get(key)) || 0;
  if (used >= limit) return { ok: false, left: 0 };
  await env.QUOTA.put(key, String(used + 1), { expirationTtl: 60 * 60 * 48 });
  return { ok: true, left: limit - used - 1 };
}

async function handle(req, env) {
  const url = new URL(req.url);
  const origin = req.headers.get('Origin') || '';
  const path = url.pathname;

  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(env, origin) });
  if (path === '/health') return json(env, origin, 200, { ok: true, mode: cfg(env, 'ACCESS_MODE'), enabled: cfg(env, 'RELAY_ENABLED') === 'true' });
  if (cfg(env, 'RELAY_ENABLED') !== 'true') return json(env, origin, 503, { error: 'relay_paused' });
  // Browsers on other sites can't use the relay. (Non-browser callers have no Origin; they
  // still need a valid session token, which needs the invite code in closed mode.)
  if (origin && !list(env, 'ALLOWED_ORIGINS').includes(origin)) return json(env, '', 403, { error: 'origin_not_allowed' });
  if (blocked(env, req.cf)) return json(env, origin, 451, { error: 'region_not_available' });
  if (!env.SESSION_SECRET || !env.TINFOIL_API_KEY) return json(env, origin, 500, { error: 'relay_not_configured' });

  const ip = req.headers.get('CF-Connecting-IP') || '0.0.0.0';
  const tag = await ipTag(env, ip);

  // --- session ---
  if (path === '/session' && req.method === 'POST') {
    if (cfg(env, 'ACCESS_MODE') !== 'open') {
      const inv = req.headers.get('X-Invite') || '';
      if (!env.INVITE_CODE || !sameBytes(enc.encode(inv), enc.encode(env.INVITE_CODE))) return json(env, origin, 403, { error: 'invite_required' });
    }
    return json(env, origin, 200, { token: await makeToken(env, tag), ttl: Number(cfg(env, 'SESSION_TTL_SEC')), freeDaily: Number(cfg(env, 'FREE_DAILY')) });
  }

  // --- attestation relays (GET, no token needed, nothing secret is sent upstream) ---
  if (path === '/.well-known/tinfoil-attestation' && req.method === 'GET') {
    const nonce = url.searchParams.get('nonce') || '';
    const base = validHost(env, url.searchParams.get('enclave'));
    if (!/^[0-9a-f]{16,128}$/i.test(nonce) || !base) return json(env, origin, 400, { error: 'bad_request' });
    const up = await fetch(base + '/.well-known/tinfoil-attestation?nonce=' + nonce, { headers: { Accept: req.headers.get('Accept') || '*/*' } });
    return passResponse(env, origin, up);
  }
  if (path === '/router-attestation' && req.method === 'GET') {
    const nonce = url.searchParams.get('nonce') || '';
    if (!/^[0-9a-f]{16,128}$/i.test(nonce)) return json(env, origin, 400, { error: 'bad_request' });
    const q = new URLSearchParams({ nonce });
    const ex = url.searchParams.get('exclude');
    if (ex) { if (!/^[a-z0-9.,-]{1,2000}$/i.test(ex)) return json(env, origin, 400, { error: 'bad_request' }); q.set('exclude', ex); }
    const up = await fetch(cfg(env, 'ROUTER_ATTESTATION_URL') + '?' + q, { headers: { Accept: req.headers.get('Accept') || '*/*' } });
    return passResponse(env, origin, up);
  }

  // --- sealed API proxy ---
  if (API_PATHS.has(path) && (req.method === 'POST' || req.method === 'GET')) {
    const auth = req.headers.get('Authorization') || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    if (!(await readToken(env, token, tag))) return json(env, origin, 401, { error: 'session_required' });

    const base = upstreamOrigin(env, req.headers.get('X-Tinfoil-Enclave-Url'));
    if (!base) return json(env, origin, 400, { error: 'upstream_not_allowed' });

    let body = null;
    if (req.method === 'POST') {
      const max = Number(cfg(env, 'MAX_BODY_BYTES'));
      const len = Number(req.headers.get('Content-Length') || 0);
      if (len > max) return json(env, origin, 413, { error: 'body_too_large' });
      if (!req.body) return json(env, origin, 400, { error: 'body_required' });
      body = capStream(req.body, max);
    }

    let left;
    if (COUNTED_PATHS.has(path)) {
      const q = await useQuota(env, tag);
      if (!q.ok) return json(env, origin, 429, { error: 'free_limit_reached', resetsAt: utcDay(Date.now() + 864e5) + 'T00:00:00Z' }, { 'X-SealMind-Remaining': '0' });
      left = q.left;
    }

    const h = new Headers();
    for (const k of PASS_REQ) { const v = req.headers.get(k); if (v) h.set(k, v); }
    h.set('Authorization', 'Bearer ' + env.TINFOIL_API_KEY);

    let up;
    try {
      up = await fetch(base + path + url.search, { method: req.method, headers: h, body, duplex: body ? 'half' : undefined });
    } catch {
      return json(env, origin, 502, { error: 'upstream_unreachable' });
    }
    return passResponse(env, origin, up, left != null ? { 'X-SealMind-Remaining': String(left) } : null);
  }

  return json(env, origin, 404, { error: 'not_found' });
}

export default {
  async fetch(req, env) {
    try { return await handle(req, env); }
    catch { return json(env, req.headers.get('Origin') || '', 500, { error: 'relay_error' }); }
  },
};

