// SealMind relay for NEAR AI Cloud. Cloudflare Worker, single file, no build step.
//
// browser ──(E2EE v4: whole request sealed to the attested model key)──▶ relay ──(+ API key)──▶ cloud-api.near.ai
//
// What it does
//   1. Chat proxy: POST /v1/chat/completions. The browser verifies the gateway and model
//      attestation and seals the full request to the model's key. This relay only accepts
//      sealed requests (outer JSON = model, encrypted_request, stream; E2EE v4 headers),
//      adds the NEAR AI API key and forwards. It never reads, logs or stores message content.
//   2. Public attestation pass-through (GET, no key sent upstream):
//        /v1/attestation/report   /v1/model/{id}
//   3. Response signature lookup: GET /v1/signature/{id} (session needed, key added).
//   4. Free tier: POST /session gives a short-lived token; chat requests are counted per
//      hashed IP per UTC day (KV), FREE_DAILY per day.
//   5. Guards: allowed origins (CORS), model allowlist, plaintext requests refused,
//      blocked regions, body size cap, closed mode (invite code), kill switch.
//   6. Open mode: /session needs a Cloudflare Turnstile token (or the invite code).
//   7. Cost guard: free messages stop for everyone when the estimated free spend of the
//      UTC day reaches SPEND_CAP_USD. Answers longer than MAX_OUT_CHUNKS are cut.
//      The relay can't read sealed answers, so cost is estimated from sizes: input from the
//      sealed request length, output from the number of streamed chunks (about 1 token each).
//   8. Credits (ETH or USDC on several networks, see NETWORKS): a browser-made credit key (never stored here, only a hash)
//      names an account. The payer appends the account id to a normal USDC transfer; the relay
//      checks the transaction on chain and adds the amount. Paid messages are charged
//      estimated cost x PRICE_MARKUP after the answer ends.
//   9. Monitoring: cron (scheduled) checks the AI service and the free spend, keeps a status
//      for GET /status.
//
// Bindings
//   D1 database   DB      (recommended: counters, credits, payments; tables made on first use)
//   KV namespace  QUOTA   (used only when DB is not bound)
//   Secrets       NEAR_API_KEY, SESSION_SECRET, INVITE_CODE, TURNSTILE_SECRET
//   Vars          see DEFAULTS (all optional)

const DEFAULTS = {
  RELAY_ENABLED: 'true',
  ACCESS_MODE: 'closed', // 'closed' = invite code needed for /session, 'open' = public
  FREE_DAILY: '10',
  ALLOWED_ORIGINS: 'https://sealmind.tech,https://www.sealmind.tech,https://sealmind-site.pages.dev',
  UPSTREAM: 'https://cloud-api.near.ai',
  // Only models NEAR runs itself in a TEE with model attestation and E2EE.
  ALLOWED_MODELS: 'z-ai/glm-5.3-flash,deepseek-ai/DeepSeek-V4.1-Flash-1017,Qwen/Qwen3.6-35B-A3B-FP8,Qwen/Qwen3.8-27B,Qwen/Qwen3-VL-30B-A3B-Instruct',
  // Draft list, to be confirmed with legal review (belum dicek final).
  BLOCKED_COUNTRIES: 'CU,IR,KP,SY',
  BLOCKED_REGIONS: 'UA-43,UA-40,UA-14,UA-09',
  MAX_BODY_BYTES: String(1024 * 1024),
  SESSION_TTL_SEC: '3600',
  TURNSTILE_SITEKEY: '',            // public site key; secret goes in TURNSTILE_SECRET
  SPEND_CAP_USD: '5',               // free messages, all users, per UTC day (estimate)
  MAX_OUT_CHUNKS: '4000',           // longer answers are cut
  PRICE_MARKUP: '1.5',              // paid price = estimated cost x this
  MIN_BALANCE_USD: '0.01',          // credits needed to send a paid message
  API_MIN_BALANCE_USD: '0.05',      // credits needed for an API call (API keys use credits only)
  API_RPM: '30',                    // API calls per minute per key
  BLOCKED_ACCTS: '',                // credit account ids blocked for abuse (comma list)
  ARB_RPC: 'https://arbitrum-one-rpc.publicnode.com', // for the ETH/USD price feed
  TREASURY: '',                     // receiving address; payments are off while empty
  MIN_TOPUP_USD: '1',
  MAX_TOPUP_USD: '200',
  NETWORKS: '4663,42161,8453,10,1,137', // payment networks, in menu order
  ETH_USD_FEED: '0x639fe6ab55c921f74e7fac1ee960c0b6293ba612', // Chainlink ETH / USD on Arbitrum One
};

// NEAR AI Cloud list prices, USD per 1M tokens (input, output). Used for estimates only.
const PRICES = {
  'z-ai/glm-5.3-flash': [0.08, 0.50],
  'deepseek-ai/DeepSeek-V4.1-Flash-1017': [0.30, 1.20],
  'Qwen/Qwen3.6-35B-A3B-FP8': [0.17, 1.10],
  'Qwen/Qwen3.8-27B': [0.04, 1.35],
  'Qwen/Qwen3-VL-30B-A3B-Instruct': [0.15, 0.55],
};
const DEFAULT_PRICE = [0.30, 1.50];

// Payment networks. ETH = native ETH sent to TREASURY with the account id as tx data.
// USDC = Circle's native USDC transfer to TREASURY with the account id after the calldata.
// RPC can be changed with a var RPC_<chain id>. Turn networks on/off with NETWORKS.
const NETWORKS = {
  4663:  { name: 'Robinhood Chain', eth: true, usdc: null, rpc: ['https://rpc.mainnet.chain.robinhood.com'], explorer: 'https://robinhoodchain.blockscout.com', conf: 3 },
  42161: { name: 'Arbitrum One', eth: true, usdc: '0xaf88d065e77c8cc2239327c5edb3a432268e5831', rpc: ['https://arbitrum-one-rpc.publicnode.com', 'https://arb1.arbitrum.io/rpc'], explorer: 'https://arbiscan.io', conf: 3 },
  8453:  { name: 'Base', eth: true, usdc: '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', rpc: ['https://base-rpc.publicnode.com', 'https://mainnet.base.org'], explorer: 'https://basescan.org', conf: 3 },
  10:    { name: 'OP Mainnet', eth: true, usdc: '0x0b2c639c533813f4aa9d7837caf62653d097ff85', rpc: ['https://optimism-rpc.publicnode.com', 'https://mainnet.optimism.io'], explorer: 'https://optimistic.etherscan.io', conf: 3 },
  1:     { name: 'Ethereum', eth: true, usdc: '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48', rpc: ['https://ethereum-rpc.publicnode.com', 'https://eth.llamarpc.com'], explorer: 'https://etherscan.io', conf: 6 },
  137:   { name: 'Polygon', eth: false, usdc: '0x3c499c542cef5e3811e1192ce70d8cc03d5c3359', rpc: ['https://polygon-bor-rpc.publicnode.com', 'https://polygon-rpc.com'], explorer: 'https://polygonscan.com', conf: 10 },
};
function networks(env) {
  return list(env, 'NETWORKS').map(Number).filter(id => NETWORKS[id]).map(id => ({ id, ...NETWORKS[id], rpc: env && env['RPC_' + id] ? [env['RPC_' + id], ...NETWORKS[id].rpc] : NETWORKS[id].rpc }));
}
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';

// Request headers passed upstream on chat / signature calls. Everything else (cookies,
// our session token, client IP hints) is dropped. Authorization is replaced with our key.
const PASS_REQ = ['content-type', 'accept', 'x-encryption-version', 'x-model-pub-key', 'x-client-pub-key',
  'x-key-mode', 'x-signing-algo', 'x-encrypt-all-fields', 'x-no-aliasing'];
// Sent by the OpenAI client inside the NEAR SDK. Allowed by CORS, never forwarded.
const SDK_HEADERS = 'x-stainless-os, x-stainless-arch, x-stainless-lang, x-stainless-package-version, x-stainless-retry-count, x-stainless-runtime, x-stainless-runtime-version, x-stainless-timeout';
const PASS_REQ_PUBLIC = ['accept', 'x-no-aliasing'];
const PASS_RES = ['content-type', 'x-generation-id', 'x-request-id', 'cache-control'];
const E2EE_FIELDS = new Set(['model', 'encrypted_request', 'stream']);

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

async function makeToken(env, tag, acct = null, now = Date.now()) {
  const payload = b64u(enc.encode(JSON.stringify({ t: tag, a: acct, e: Math.floor(now / 1000) + Number(cfg(env, 'SESSION_TTL_SEC')) })));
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
  return p.t === tag && typeof p.e === 'number' && p.e * 1000 > now ? { acct: typeof p.a === 'string' ? p.a : null } : false;
}

function corsHeaders(env, origin) {
  const h = new Headers();
  if (origin && list(env, 'ALLOWED_ORIGINS').includes(origin)) {
    h.set('Access-Control-Allow-Origin', origin);
    h.set('Vary', 'Origin');
    h.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    h.set('Access-Control-Allow-Headers', 'Authorization, Content-Type, Accept, X-Invite, X-Turnstile, X-Credit-Key, ' + PASS_REQ.join(', ') + ', ' + SDK_HEADERS);
    h.set('Access-Control-Expose-Headers', 'X-Generation-Id, X-Request-Id, X-SealMind-Remaining, X-SealMind-Paid');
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
function passResponse(env, origin, up, extra) {
  const h = corsHeaders(env, origin);
  for (const k of PASS_RES) { const v = up.headers.get(k); if (v) h.set(k, v); }
  h.set('Cache-Control', 'no-store');
  if (extra) for (const [k, v] of Object.entries(extra)) h.set(k, v);
  return new Response(up.body, { status: up.status, headers: h });
}
function blocked(env, cf) {
  if (!cf) return false;
  const c = String(cf.country || '').toUpperCase();
  if (list(env, 'BLOCKED_COUNTRIES').includes(c)) return true;
  const r = c && cf.regionCode ? c + '-' + String(cf.regionCode).toUpperCase() : '';
  return !!r && list(env, 'BLOCKED_REGIONS').includes(r);
}
// ---------- storage: D1 when bound (atomic), else KV (old setup) ----------
let schema = null;
async function D(env) {
  if (!env.DB) return null;
  if (!schema) schema = env.DB.batch([
    env.DB.prepare('CREATE TABLE IF NOT EXISTS counters (k TEXT PRIMARY KEY, n INTEGER NOT NULL, exp INTEGER NOT NULL)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS credits (acct TEXT PRIMARY KEY, micro INTEGER NOT NULL, updated INTEGER NOT NULL)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS payments (tx TEXT PRIMARY KEY, acct TEXT NOT NULL, micro INTEGER NOT NULL, at INTEGER NOT NULL)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS proof_log (model TEXT NOT NULL, part TEXT NOT NULL, compose TEXT NOT NULL, os TEXT NOT NULL, signer TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, PRIMARY KEY (model, part, compose, os, signer))'),
  ]).catch(e => { schema = null; throw e; });
  await schema;
  return env.DB;
}
const nowS = () => Math.floor(Date.now() / 1000);
async function cGet(env, k) {
  const db = await D(env);
  if (db) { const r = await db.prepare('SELECT n FROM counters WHERE k = ?1').bind(k).first(); return r ? Number(r.n) : 0; }
  return Number(await env.QUOTA.get(k)) || 0;
}
// Adds delta and returns the new value.
async function cAdd(env, k, delta, ttl = 60 * 60 * 48) {
  const db = await D(env);
  if (db) {
    const r = await db.prepare('INSERT INTO counters (k, n, exp) VALUES (?1, ?2, ?3) ON CONFLICT(k) DO UPDATE SET n = n + excluded.n RETURNING n')
      .bind(k, delta, nowS() + ttl).first();
    return Number(r.n);
  }
  const n = (Number(await env.QUOTA.get(k)) || 0) + delta;
  await env.QUOTA.put(k, String(n), { expirationTtl: ttl });
  return n;
}
async function metaGet(env, k) {
  const db = await D(env);
  if (db) { const r = await db.prepare('SELECT v FROM meta WHERE k = ?1').bind(k).first(); return r ? r.v : null; }
  return env.QUOTA ? await env.QUOTA.get('m:' + k) : null;
}
async function metaSet(env, k, v) {
  const db = await D(env);
  if (db) return db.prepare('INSERT INTO meta (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v').bind(k, v).run();
  if (env.QUOTA) return env.QUOTA.put('m:' + k, v);
}
async function useQuota(env, tag) {
  const limit = Number(cfg(env, 'FREE_DAILY'));
  const key = 'q:' + utcDay() + ':' + tag;
  const n = await cAdd(env, key, 1);
  if (n > limit) { await cAdd(env, key, -1); return { ok: false, left: 0 }; }
  return { ok: true, left: limit - n, undo: () => cAdd(env, key, -1) };
}
async function freeLeft(env, tag) { return Math.max(0, Number(cfg(env, 'FREE_DAILY')) - await cGet(env, 'q:' + utcDay() + ':' + tag)); }
function micro(env, k) { return Math.round(Number(cfg(env, k)) * 1e6); }
async function freeSpend(env) { return cGet(env, 'spend:free:' + utcDay()); }
async function creditsOf(env, acct) {
  const db = await D(env); if (!db || !acct) return null;
  const r = await db.prepare('SELECT micro FROM credits WHERE acct = ?1').bind(acct).first();
  return r ? Number(r.micro) : 0;
}
async function charge(env, acct, amount) {
  const db = await D(env); if (!db || !acct || amount <= 0) return;
  await db.prepare('INSERT INTO credits (acct, micro, updated) VALUES (?1, ?2, ?3) ON CONFLICT(acct) DO UPDATE SET micro = micro + excluded.micro, updated = excluded.updated')
    .bind(acct, -amount, nowS()).run();
}

// ---------- cost estimate (sealed traffic, sizes only) ----------
function priceOf(model) { return PRICES[model] || DEFAULT_PRICE; }
// Sealed request: hex ciphertext ≈ 2 chars per plaintext byte; ~3.5 bytes per token (rounded up).
function inputMicro(model, hexLen) { return Math.ceil((hexLen / 2 / 3.5) * priceOf(model)[0]); }
function outputMicro(model, chunks) { return Math.ceil(chunks * priceOf(model)[1]); }
// Non-streamed answer: one sealed JSON object, estimated from its size like the request.
function outputMicroBytes(model, bytes) { return Math.ceil((bytes / 2 / 3.5) * priceOf(model)[1]); }

// Counts SSE records ("data:") without reading them, cuts the stream past maxChunks and
// calls done(chunks) once at the end (or on cancel).
function meter(body, maxChunks, done) {
  let chunks = 0, bytes = 0, tail = '', finished = false;
  const dec = new TextDecoder();
  const finish = () => { if (!finished) { finished = true; return done(chunks, bytes); } };
  const t = new TransformStream({
    transform(part, ctl) {
      bytes += part.byteLength;
      const text = tail + dec.decode(part, { stream: true });
      let i = 0; for (;;) { const j = text.indexOf('data:', i); if (j < 0) break; chunks++; i = j + 5; }
      tail = text.slice(-4);
      if (chunks > maxChunks) { ctl.enqueue(part); ctl.terminate(); return finish(); }
      ctl.enqueue(part);
    },
    flush() { return finish(); },
  });
  const reader = body.getReader();
  const src = new ReadableStream({
    async pull(c) { const { done, value } = await reader.read(); if (done) c.close(); else c.enqueue(value); },
    async cancel(r) { try { await reader.cancel(r); } catch {} await finish(); },
  });
  return src.pipeThrough(t);
}

// ---------- Turnstile ----------
async function turnstileOk(env, token, ip) {
  if (!token || token.length > 4096) return false;
  const fd = new FormData();
  fd.append('secret', env.TURNSTILE_SECRET); fd.append('response', token); fd.append('remoteip', ip);
  try {
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: fd });
    const j = await r.json();
    return !!j.success;
  } catch { return false; }
}

// ---------- credits account ----------
// Credit key: 43 base64url chars (32 random bytes) made in the browser. The account id is the
// first 16 bytes of SHA-256("sealmind-acct:" + key), in hex. The key itself is never stored.
async function acctOf(key) {
  if (!/^[A-Za-z0-9_-]{43}$/.test(key || '')) return null;
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode('sealmind-acct:' + key)));
  return [...h.slice(0, 16)].map(b => b.toString(16).padStart(2, '0')).join('');
}
// Tries each RPC address in turn until one answers.
async function rpc(env, method, params, urls = [cfg(env, 'ARB_RPC'), 'https://arb1.arbitrum.io/rpc']) {
  let last;
  for (const url of [].concat(urls)) {
    try {
      const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
      if (!r.ok) { last = new Error('rpc_http_' + r.status); continue; }
      const j = await r.json();
      if (j.error) { last = new Error('rpc_error'); continue; }
      return j.result;
    } catch (e) { last = e; }
  }
  throw last || new Error('rpc');
}
// ETH price in micro-USD from the Chainlink feed. The feed's own description is checked, and
// a stale answer (> 26 h) is refused.
let priceCache = null;
const PRICE_SOURCES = env => [
  { feed: cfg(env, 'ETH_USD_FEED'), rpc: [cfg(env, 'ARB_RPC'), 'https://arb1.arbitrum.io/rpc'] },        // Arbitrum One
  { feed: '0x5f4ec3df9cbd43714fe2740f5e3616155c5b8419', rpc: ['https://ethereum-rpc.publicnode.com', 'https://eth.llamarpc.com'] }, // Ethereum
];
async function ethPrice(env) {
  if (priceCache && Date.now() - priceCache.at < 60e3) return priceCache.micro;
  let last;
  for (const src of PRICE_SOURCES(env)) {
    try { const micro = await feedPrice(env, src.feed, src.rpc); priceCache = { at: Date.now(), micro }; return micro; }
    catch (e) { last = e; }
  }
  throw last;
}
async function feedPrice(env, feed, urls) {
  const desc = await rpc(env, 'eth_call', [{ to: feed, data: '0x7284e416' }, 'latest'], urls);
  const hex = String(desc).slice(2), len = parseInt(hex.slice(64, 128), 16);
  const text = new TextDecoder().decode(Uint8Array.from((hex.slice(128, 128 + len * 2).match(/../g) || []).map(h => parseInt(h, 16))));
  if (text !== 'ETH / USD') throw new Error('feed');
  const r = String(await rpc(env, 'eth_call', [{ to: feed, data: '0xfeaf968c' }, 'latest'], urls)).slice(2);
  const answer = BigInt('0x' + r.slice(64, 128)), updated = Number(BigInt('0x' + r.slice(192, 256)));
  if (answer <= 0n || Date.now() / 1000 - updated > 26 * 3600) throw new Error('stale');
  return Number(answer / 100n); // 8 decimals → 6
}
const pad32 = a => '0x' + a.toLowerCase().replace(/^0x/, '').padStart(64, '0');
// Checks one payment on one network: ETH to TREASURY with the account id as data, or a USDC
// transfer to TREASURY whose calldata ends with the account id.
async function checkPayment(env, txh, acct, chain) {
  const N = networks(env).find(n => n.id === chain);
  if (!N) return { error: 'wrong_chain' };
  const treasury = cfg(env, 'TREASURY').toLowerCase(), usdc = (N.usdc || '').toLowerCase();
  const t = await rpc(env, 'eth_getTransactionByHash', [txh], N.rpc);
  if (!t) return { error: 'tx_not_found' };
  if (t.chainId != null && Number(t.chainId) !== chain) return { error: 'wrong_chain' };
  const to = String(t.to).toLowerCase(), input = String(t.input || '').toLowerCase();
  let amount, eth = false;
  if (to === treasury) {
    if (!N.eth) return { error: 'not_a_sealmind_payment' };
    if (input !== '0x' + acct) return { error: input.length === 34 ? 'other_account' : 'not_a_sealmind_payment' };
    if (BigInt(t.value || '0x0') <= 0n) return { error: 'no_value' };
    eth = true;
  } else if (usdc && to === usdc) {
    if (!input.startsWith('0xa9059cbb') || input.length !== 138 + 32) return { error: 'not_a_sealmind_payment' };
    if ('0x' + input.slice(34, 74) !== treasury) return { error: 'wrong_receiver' };
    if (input.slice(138) !== acct) return { error: 'other_account' };
    amount = BigInt('0x' + input.slice(74, 138));
    if (amount < BigInt(micro(env, 'MIN_TOPUP_USD')) || amount > BigInt(micro(env, 'MAX_TOPUP_USD'))) return { error: 'amount_out_of_range' };
  } else return { error: usdc ? 'wrong_receiver' : 'wrong_receiver' };
  if (!t.blockNumber) return { error: 'pending' };
  const rc = await rpc(env, 'eth_getTransactionReceipt', [txh], N.rpc);
  if (!rc) return { error: 'pending' };
  if (rc.status !== '0x1') return { error: 'tx_failed' };
  if (!eth) {
    const amt = '0x' + amount.toString(16).padStart(64, '0');
    const log = (rc.logs || []).find(l => String(l.address).toLowerCase() === usdc && l.topics?.[0] === TRANSFER_TOPIC
      && l.topics[1]?.toLowerCase() === pad32(t.from) && l.topics[2]?.toLowerCase() === pad32(treasury) && String(l.data).toLowerCase() === amt);
    if (!log) return { error: 'no_transfer' };
  }
  const head = Number(await rpc(env, 'eth_blockNumber', [], N.rpc));
  if (head - Number(rc.blockNumber) + 1 < N.conf) return { error: 'pending' };
  if (!eth) return { amount: Number(amount) };
  const usd = Number(BigInt(t.value) * BigInt(await ethPrice(env)) / 10n ** 18n);
  // small margin around the limits for price moves between paying and adding
  if (usd < micro(env, 'MIN_TOPUP_USD') * 0.9 || usd > micro(env, 'MAX_TOPUP_USD') * 1.1) return { error: 'amount_out_of_range' };
  return { amount: usd, eth: true };
}

// ---------- status + alerts ----------
// Email alerts are not wired yet (no email binding). Status is kept for GET /status.
async function sendAlert() { return false; }
// Public proof log: which enclave identity (software measurement + signing key) each model
// presented, as served by the provider. The relay records it; it does not verify it. Browsers
// and the SDK verify the full report themselves on every chat.
const hex64 = v => typeof v === 'string' && /^[0-9a-fx]{16,200}$/i.test(v) ? v.toLowerCase() : '';
async function recordProof(env) {
  const db = await D(env); if (!db) return 0;
  const now = nowS(); let n = 0;
  // One model per run keeps each cron run small (reports are ~0.5 MB each).
  const all = list(env, 'ALLOWED_MODELS');
  const i = (Number(await metaGet(env, 'proof_i')) || 0) % all.length;
  await metaSet(env, 'proof_i', String(i + 1));
  for (const model of (all.length ? [all[i]] : [])) {
    const up = await upstream(env, '/v1/attestation/report?model=' + encodeURIComponent(model) + '&signing_algo=ed25519', { headers: { accept: 'application/json' } });
    if (!up || !up.ok) continue;
    let r; try { r = await up.json(); } catch { continue; }
    const rows = [];
    const g = r.gateway_attestation;
    if (g) rows.push(['gateway', hex64(g.info?.compose_hash), hex64(g.info?.os_image_hash), hex64(g.signing_address)]);
    for (const m of r.model_attestations || []) rows.push(['model', hex64(m.info?.compose_hash), hex64(m.info?.os_image_hash), hex64(m.signing_public_key || m.signing_address)]);
    for (const [part, compose, os, signer] of rows) {
      if (!compose || !signer) continue;
      await db.prepare('INSERT INTO proof_log (model, part, compose, os, signer, first_seen, last_seen) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6) ON CONFLICT(model, part, compose, os, signer) DO UPDATE SET last_seen = excluded.last_seen')
        .bind(model, part, compose, os, signer, now).run();
      n++;
    }
  }
  await db.prepare('DELETE FROM proof_log WHERE last_seen < ?1').bind(now - 90 * 86400).run();
  await metaSet(env, 'proof_at', String(now));
  return n;
}

async function runCheck(env) {
  const model = list(env, 'ALLOWED_MODELS')[0];
  const t0 = Date.now();
  const up = await upstream(env, '/v1/model/' + encodeURIComponent(model), { headers: { accept: 'application/json' } });
  const upOk = !!up && up.ok;
  const cap = micro(env, 'SPEND_CAP_USD'), spent = await freeSpend(env);
  const lastAuth = Number(await metaGet(env, 'upstream_auth_at')) || 0;
  const creditProblem = Date.now() - lastAuth < 3600e3;
  const st = { at: new Date().toISOString(), upstream: upOk ? 'ok' : 'down', ms: Date.now() - t0,
    freePool: spent >= cap ? 'empty' : spent >= cap * 0.8 ? 'low' : 'ok', aiAccount: creditProblem ? 'problem' : 'ok' };
  await metaSet(env, 'status', JSON.stringify(st));
  if (!upOk) await sendAlert(env, 'down', 'AI service not answering', 'The relay could not reach the AI service. Chat may be down.');
  if (creditProblem) await sendAlert(env, 'credit', 'AI account refused the key', 'NEAR AI refused the API key (401/402/403) in the last hour. The NEAR balance may be empty. Top up or check the key.');
  if (st.freePool !== 'ok') await sendAlert(env, 'pool', 'Free messages ' + (st.freePool === 'empty' ? 'stopped' : 'at 80%'), `Free spend today: about $${(spent / 1e6).toFixed(2)} of $${(cap / 1e6).toFixed(2)}.`);
  return st;
}

function pickHeaders(req, names) {
  const h = new Headers();
  for (const k of names) { const v = req.headers.get(k); if (v && v.length <= 2048) h.set(k, v); }
  return h;
}
async function upstream(env, path, init) {
  try { return await fetch(cfg(env, 'UPSTREAM') + path, { ...init, redirect: 'manual' }); }
  catch { return null; }
}
// Reads at most max bytes, without looking at what they mean.
async function readCapped(req, max) {
  const len = Number(req.headers.get('Content-Length') || 0);
  if (len > max) return null;
  const r = req.body.getReader(); const parts = []; let n = 0;
  for (;;) {
    const { done, value } = await r.read();
    if (done) break;
    n += value.byteLength;
    if (n > max) { try { await r.cancel(); } catch {} return null; }
    parts.push(value);
  }
  const out = new Uint8Array(n); let o = 0;
  for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
}

async function handle(req, env) {
  const url = new URL(req.url);
  const origin = req.headers.get('Origin') || '';
  const path = url.pathname;

  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(env, origin) });
  if (path === '/health') {
    const payOn = !!env.DB && /^0x[0-9a-fA-F]{40}$/.test(cfg(env, 'TREASURY'));
    return json(env, origin, 200, { ok: true, provider: 'near-ai', mode: cfg(env, 'ACCESS_MODE'), enabled: cfg(env, 'RELAY_ENABLED') === 'true',
      models: list(env, 'ALLOWED_MODELS'), freeDaily: Number(cfg(env, 'FREE_DAILY')),
      turnstileSiteKey: cfg(env, 'TURNSTILE_SITEKEY') || null, captcha: !!env.TURNSTILE_SECRET && cfg(env, 'ACCESS_MODE') === 'open',
      pricing: { markup: Number(cfg(env, 'PRICE_MARKUP')), perMillionTokens: Object.fromEntries(list(env, 'ALLOWED_MODELS').map(m => [m, priceOf(m).map(x => +(x * Number(cfg(env, 'PRICE_MARKUP'))).toFixed(4))])) },
      payments: payOn ? { networks: networks(env).map(n => ({ id: n.id, name: n.name, tokens: [n.eth && 'ETH', n.usdc && 'USDC'].filter(Boolean), usdc: n.usdc, rpc: n.rpc[n.rpc.length - 1], explorer: n.explorer })),
      to: cfg(env, 'TREASURY'), min: Number(cfg(env, 'MIN_TOPUP_USD')), max: Number(cfg(env, 'MAX_TOPUP_USD')) } : null });
  }
  if (path === '/price' && req.method === 'GET') {
    try { return json(env, origin, 200, { ethUsd: (await ethPrice(env)) / 1e6, source: 'Chainlink ETH / USD' }); }
    catch (e) { return json(env, origin, 502, { error: 'price_unavailable', detail: String(e?.message || e).slice(0, 80) }); }
  }
  if (path === '/status' && req.method === 'GET') {
    let st = null; try { st = JSON.parse(await metaGet(env, 'status') || 'null'); } catch {}
    return json(env, origin, 200, { enabled: cfg(env, 'RELAY_ENABLED') === 'true', ...(st || { at: null, upstream: 'unknown', freePool: 'unknown', aiAccount: 'unknown' }) });
  }
  if (path === '/proof-log' && req.method === 'GET') {
    const db = await D(env); if (!db) return json(env, origin, 503, { error: 'log_off' });
    const { results } = await db.prepare('SELECT model, part, compose, os, signer, first_seen, last_seen FROM proof_log ORDER BY last_seen DESC, first_seen DESC LIMIT 300').all();
    return json(env, origin, 200, { checkedAt: Number(await metaGet(env, 'proof_at')) || null, every: 'one model per check, checks every 30 min', note: 'Recorded as served by the provider. Not verified by the relay; verify with your browser or the SDK.', entries: results });
  }
  if (cfg(env, 'RELAY_ENABLED') !== 'true') return json(env, origin, 503, { error: 'relay_paused' });
  if (origin && !list(env, 'ALLOWED_ORIGINS').includes(origin)) return json(env, '', 403, { error: 'origin_not_allowed' });
  if (blocked(env, req.cf)) return json(env, origin, 451, { error: 'region_not_available' });

  // --- public attestation pass-through (no key, no session) ---
  if (req.method === 'GET' && path === '/v1/attestation/report') {
    const q = new URLSearchParams();
    for (const [k, v] of url.searchParams) {
      if (!['model', 'provider', 'nonce', 'signing_algo', 'signing_address', 'include_tls_fingerprint'].includes(k) || v.length > 256) return json(env, origin, 400, { error: 'bad_request' });
      q.set(k, v);
    }
    const model = q.get('model');
    if (model && !list(env, 'ALLOWED_MODELS').includes(model)) return json(env, origin, 403, { error: 'model_not_allowed' });
    const up = await upstream(env, path + '?' + q, { headers: pickHeaders(req, PASS_REQ_PUBLIC) });
    return up ? passResponse(env, origin, up) : json(env, origin, 502, { error: 'upstream_unreachable' });
  }
  if (req.method === 'GET' && path.startsWith('/v1/model/')) {
    const model = decodeURIComponent(path.slice('/v1/model/'.length));
    if (!list(env, 'ALLOWED_MODELS').includes(model)) return json(env, origin, 403, { error: 'model_not_allowed' });
    const up = await upstream(env, '/v1/model/' + encodeURIComponent(model), { headers: pickHeaders(req, PASS_REQ_PUBLIC) });
    return up ? passResponse(env, origin, up) : json(env, origin, 502, { error: 'upstream_unreachable' });
  }

  if (!env.SESSION_SECRET || !env.NEAR_API_KEY) return json(env, origin, 500, { error: 'relay_not_configured' });
  const ip = req.headers.get('CF-Connecting-IP') || '0.0.0.0';
  const tag = await ipTag(env, ip);

  // --- session ---
  if (path === '/session' && req.method === 'POST') {
    const inv = req.headers.get('X-Invite') || '';
    const invited = !!env.INVITE_CODE && !!inv && sameBytes(enc.encode(inv), enc.encode(env.INVITE_CODE));
    if (cfg(env, 'ACCESS_MODE') !== 'open') {
      if (!invited) return json(env, origin, 403, { error: 'invite_required' });
    } else if (env.TURNSTILE_SECRET && !invited) {
      if (!(await turnstileOk(env, req.headers.get('X-Turnstile') || '', ip))) return json(env, origin, 403, { error: 'captcha_required' });
    }
    const ck = req.headers.get('X-Credit-Key');
    const acct = ck ? await acctOf(ck) : null;
    if (ck && !acct) return json(env, origin, 400, { error: 'bad_credit_key' });
    if (acct && list(env, 'BLOCKED_ACCTS').includes(acct)) return json(env, origin, 403, { error: 'key_blocked' });
    return json(env, origin, 200, { token: await makeToken(env, tag, acct), ttl: Number(cfg(env, 'SESSION_TTL_SEC')),
      freeDaily: Number(cfg(env, 'FREE_DAILY')), freeLeft: await freeLeft(env, tag), acct, credits: await creditsOf(env, acct) });
  }

  const auth = req.headers.get('Authorization') || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  // API key = "smk_" + credit key. It pays with credits only and never uses free messages.
  const apiKey = token.startsWith('smk_');
  const session0 = async () => apiKey ? ((a => a && { acct: a, api: true })(await acctOf(token.slice(4)))) : readToken(env, token, tag);
  const session = async () => { const s = await session0(); return s && s.acct && list(env, 'BLOCKED_ACCTS').includes(s.acct) ? false : s; };

  // --- credits ---
  if (req.method === 'GET' && path === '/credits') {
    const s = await session(); if (!s) return json(env, origin, 401, { error: apiKey ? 'bad_api_key' : 'session_required' });
    return json(env, origin, 200, { acct: s.acct, credits: await creditsOf(env, s.acct), freeLeft: await freeLeft(env, tag), freeDaily: Number(cfg(env, 'FREE_DAILY')) });
  }
  if (req.method === 'POST' && path === '/credits/claim') {
    const s = await session(); if (!s) return json(env, origin, 401, { error: apiKey ? 'bad_api_key' : 'session_required' });
    if (!s.acct) return json(env, origin, 400, { error: 'credit_key_required' });
    const db = await D(env);
    if (!db || !/^0x[0-9a-fA-F]{40}$/.test(cfg(env, 'TREASURY'))) return json(env, origin, 503, { error: 'payments_off' });
    // a few tries per IP per hour, so the RPC isn't used as a free service
    if (await cAdd(env, 'claim:' + new Date().toISOString().slice(0, 13) + ':' + tag, 1, 7200) > 30) return json(env, origin, 429, { error: 'too_many_tries' });
    let body; try { body = JSON.parse(new TextDecoder().decode(await readCapped(req, 512) || new Uint8Array())); } catch { return json(env, origin, 400, { error: 'bad_json' }); }
    const txh = String(body?.tx || '').toLowerCase();
    if (!/^0x[0-9a-f]{64}$/.test(txh)) return json(env, origin, 400, { error: 'bad_tx' });
    const chain = Number(body?.chain || 42161);
    if (!networks(env).some(n => n.id === chain)) return json(env, origin, 400, { error: 'wrong_chain' });
    const pid = chain + ':' + txh; // payment id, unique per chain
    const done = await db.prepare('SELECT acct, micro FROM payments WHERE tx = ?1').bind(pid).first();
    if (done) return json(env, origin, 409, { error: done.acct === s.acct ? 'already_added' : 'other_account', credits: await creditsOf(env, s.acct) });
    let r; try { r = await checkPayment(env, txh, s.acct, chain); } catch { return json(env, origin, 502, { error: 'chain_unreachable' }); }
    if (r.error) return json(env, origin, r.error === 'pending' || r.error === 'tx_not_found' ? 202 : 400, { error: r.error });
    try {
      await db.batch([
        db.prepare('INSERT INTO payments (tx, acct, micro, at) VALUES (?1, ?2, ?3, ?4)').bind(pid, s.acct, r.amount, nowS()),
        db.prepare('INSERT INTO credits (acct, micro, updated) VALUES (?1, ?2, ?3) ON CONFLICT(acct) DO UPDATE SET micro = micro + excluded.micro, updated = excluded.updated').bind(s.acct, r.amount, nowS()),
      ]);
    } catch { return json(env, origin, 409, { error: 'already_added' }); }
    return json(env, origin, 200, { added: r.amount, credits: await creditsOf(env, s.acct) });
  }

  // --- response signature (needs our key upstream) ---
  if (req.method === 'GET' && /^\/v1\/signature\/[A-Za-z0-9._:-]{1,200}$/.test(path)) {
    if (!(await session())) return json(env, origin, 401, { error: apiKey ? 'bad_api_key' : 'session_required' });
    const algo = url.searchParams.get('signing_algo');
    const q = algo && /^(ed25519|ecdsa)$/.test(algo) ? '?signing_algo=' + algo : '';
    const h = pickHeaders(req, ['accept']);
    h.set('Authorization', 'Bearer ' + env.NEAR_API_KEY);
    const up = await upstream(env, path + q, { headers: h });
    return up ? passResponse(env, origin, up) : json(env, origin, 502, { error: 'upstream_unreachable' });
  }

  // --- sealed chat ---
  if (req.method === 'POST' && path === '/v1/chat/completions') {
    const sess = await session();
    if (!sess) return json(env, origin, 401, { error: apiKey ? 'bad_api_key' : 'session_required' });
    if (sess.api && await cAdd(env, 'rl:' + sess.acct + ':' + Math.floor(Date.now() / 60000), 1, 180) > Number(cfg(env, 'API_RPM')))
      return json(env, origin, 429, { error: 'rate_limited', retryAfter: 60 }, { 'Retry-After': '60' });
    if (req.headers.get('x-encryption-version') !== '4' || !req.headers.get('x-model-pub-key') || !req.headers.get('x-client-pub-key'))
      return json(env, origin, 400, { error: 'e2ee_required' });
    if (!req.body) return json(env, origin, 400, { error: 'body_required' });
    const raw = await readCapped(req, Number(cfg(env, 'MAX_BODY_BYTES')));
    if (!raw) return json(env, origin, 413, { error: 'body_too_large' });
    // Only the outer envelope is checked. The message itself is ciphertext we can't open.
    let outer;
    try { outer = JSON.parse(new TextDecoder().decode(raw)); } catch { return json(env, origin, 400, { error: 'bad_json' }); }
    if (!outer || typeof outer !== 'object' || Array.isArray(outer)
      || Object.keys(outer).some(k => !E2EE_FIELDS.has(k))
      || typeof outer.encrypted_request !== 'string' || !/^[0-9a-f]+$/i.test(outer.encrypted_request)
      || (outer.stream !== undefined && typeof outer.stream !== 'boolean'))
      return json(env, origin, 400, { error: 'e2ee_required' });
    if (!list(env, 'ALLOWED_MODELS').includes(outer.model)) return json(env, origin, 403, { error: 'model_not_allowed' });

    // Free first (if the day's free pool isn't used up), then credits.
    const day = utcDay(), resetsAt = utcDay(Date.now() + 864e5) + 'T00:00:00Z';
    const inMicro = inputMicro(outer.model, outer.encrypted_request.length);
    const poolOpen = !sess.api && (await freeSpend(env)) < micro(env, 'SPEND_CAP_USD');
    let q = poolOpen ? await useQuota(env, tag) : { ok: false, left: 0 };
    let paid = false;
    if (!q.ok) {
      const bal = await creditsOf(env, sess.acct);
      if (bal != null && bal >= micro(env, sess.api ? 'API_MIN_BALANCE_USD' : 'MIN_BALANCE_USD')) {
        paid = true;
        q = { ok: true, left: 0, undo: async () => {} };
      } else {
        if (sess.api) return json(env, origin, 402, { error: 'credits_required', credits: bal });
        return json(env, origin, 429, { error: poolOpen ? 'free_limit_reached' : 'free_pool_empty', resetsAt, credits: bal }, { 'X-SealMind-Remaining': '0' });
      }
    }

    const h = pickHeaders(req, PASS_REQ);
    h.set('Content-Type', 'application/json');
    h.set('Authorization', 'Bearer ' + env.NEAR_API_KEY);
    const up = await upstream(env, path, { method: 'POST', headers: h, body: raw });
    if (!up) { await q.undo(); return json(env, origin, 502, { error: 'upstream_unreachable' }); }
    // A failed call upstream doesn't use a free message. Our key problems are not shown as
    // the user's session problem.
    if (up.status === 401 || up.status === 403 || up.status === 402) {
      await q.undo(); await metaSet(env, 'upstream_auth_at', String(Date.now()));
      return json(env, origin, 502, { error: 'upstream_auth' });
    }
    if (up.status === 429) { await q.undo(); return json(env, origin, 502, { error: 'upstream_busy' }); }
    if (up.status >= 500) { await q.undo(); return passResponse(env, origin, up); }
    const markup = Number(cfg(env, 'PRICE_MARKUP'));
    const extra = { 'X-SealMind-Remaining': String(q.left), 'X-SealMind-Paid': paid ? '1' : '0' };
    if (!up.ok || !up.body) return passResponse(env, origin, up, extra);
    const body = meter(up.body, Number(cfg(env, 'MAX_OUT_CHUNKS')), async (chunks, bytes) => {
      const cost = inMicro + (outer.stream === true ? outputMicro(outer.model, chunks) : outputMicroBytes(outer.model, bytes));
      try {
        await cAdd(env, 'spend:' + (paid ? 'paid:' : 'free:') + day, cost);
        if (paid) await charge(env, sess.acct, Math.ceil(cost * markup));
      } catch {}
    });
    return passResponse(env, origin, new Response(body, { status: up.status, headers: up.headers }), extra);
  }

  return json(env, origin, 404, { error: 'not_found' });
}

export default {
  async fetch(req, env) {
    try { return await handle(req, env); }
    catch { return json(env, req.headers.get('Origin') || '', 500, { error: 'relay_error' }); }
  },
  // Cron trigger (e.g. every 10 minutes): health check, status, alerts, old counters cleanup.
  async scheduled(_ev, env, ctx) {
    ctx.waitUntil((async () => {
      try { await runCheck(env); } catch {}
      try { await recordProof(env); } catch {}
      try { const db = await D(env); if (db) await db.prepare('DELETE FROM counters WHERE exp < ?1').bind(nowS()).run(); } catch {}
    })());
  },
};
