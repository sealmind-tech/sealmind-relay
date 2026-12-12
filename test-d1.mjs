// Offline checks for open mode, cost cap, credits and status, with a real SQLite as D1.
// Run: node --no-warnings test-d1.mjs
import { DatabaseSync } from 'node:sqlite';
import worker from './worker.js';

function d1() {
  const db = new DatabaseSync(':memory:');
  const stmt = (sql, args = []) => ({
    sql, args,
    bind: (...a) => stmt(sql, a),
    first: async () => db.prepare(sql).get(...args) ?? null,
    run: async () => { db.prepare(sql).run(...args); return { success: true }; },
    all: async () => ({ results: db.prepare(sql).all(...args) }),
  });
  return {
    raw: db,
    prepare: sql => stmt(sql),
    batch: async list => {
      db.exec('BEGIN');
      try { const out = list.map(s => /returning|^select/i.test(s.sql) ? db.prepare(s.sql).all(...s.args) : db.prepare(s.sql).run(...s.args)); db.exec('COMMIT'); return out; }
      catch (e) { db.exec('ROLLBACK'); throw e; }
    },
  };
}
const DB = d1();
const TREASURY = '0x1111111111111111111111111111111111111111';
const PAYER = '0x2222222222222222222222222222222222222222';
const USDC = '0xaf88d065e77c8cc2239327c5edb3a432268e5831';
const env = { DB, NEAR_API_KEY: 'sk-test', SESSION_SECRET: 'test-secret-0123456789', INVITE_CODE: 'inv-1', FREE_DAILY: '2',
  ACCESS_MODE: 'open', TURNSTILE_SECRET: 'ts-secret', TURNSTILE_SITEKEY: '0xSITE', TREASURY, SPEND_CAP_USD: '5', MAX_OUT_CHUNKS: '50' };
const O = 'https://sealmind.tech';

// mocks
let upStatus = 200, sseChunks = 10, txs = {}, rhTxs = {}, head = 100;
globalThis.fetch = async (url, init = {}) => {
  url = String(url);
  if (url.includes('turnstile')) { const fd = init.body; return Response.json({ success: fd.get('response') === 'good' && fd.get('secret') === 'ts-secret' }); }
  if (/arbitrum|robinhood|base\.org|optimism|publicnode|polygon/.test(url)) {
    const rh = !url.includes('arbitrum');
    const { method, params } = JSON.parse(init.body);
    if (method === 'eth_call') {
      const d = params[0].data;
      if (d === '0x7284e416') { const t = Buffer.from('ETH / USD').toString('hex'); return Response.json({ result: '0x' + (32).toString(16).padStart(64, '0') + (9).toString(16).padStart(64, '0') + t.padEnd(64, '0') }); }
      if (d === '0xfeaf968c') { const w = x => BigInt(x).toString(16).padStart(64, '0'); return Response.json({ result: '0x' + w(1) + w(3000_00000000) + w(0) + w(Math.floor(Date.now() / 1000) - 60) + w(1) }); }
    }
    if (method === 'eth_blockNumber') return Response.json({ result: '0x' + head.toString(16) });
    const t = rh ? rhTxs[params[0]] : txs[params[0]];
    if (method === 'eth_getTransactionByHash') return Response.json({ result: t ? t.tx : null });
    if (method === 'eth_getTransactionReceipt') return Response.json({ result: t ? t.rc : null });
  }
  if (url.endsWith('/v1/chat/completions')) {
    if (upStatus !== 200) return new Response('{}', { status: upStatus });
    const parts = Array.from({ length: sseChunks }, (_, i) => `data: {"encrypted_chunk":"${'ab'.repeat(40)}${i}"}\n\n`).concat('data: [DONE]\n\n');
    const te = new TextEncoder();
    const body = new ReadableStream({ pull(c) { const p = parts.shift(); if (p == null) c.close(); else c.enqueue(te.encode(p)); } });
    return new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } });
  }
  if (url.includes('/v1/attestation/report')) return Response.json({ gateway_attestation: { signing_address: 'aa'.repeat(32), info: { compose_hash: 'cc'.repeat(32), os_image_hash: 'dd'.repeat(32) } },
    model_attestations: [{ signing_public_key: 'ee'.repeat(32), info: { compose_hash: 'ff'.repeat(32), os_image_hash: '11'.repeat(32) } }, { signing_public_key: 'ee'.repeat(32), info: { compose_hash: '<script>', os_image_hash: '' } }] });
  if (url.includes('/v1/model/')) return Response.json({ ok: 1 }, { status: upStatus === 200 ? 200 : 503 });
  return new Response('{}', { status: 404 });
};
const call = (path, init = {}, ip = '1.2.3.4') => worker.fetch(new Request('https://relay.test' + path, { ...init, headers: { Origin: O, 'CF-Connecting-IP': ip, ...(init.headers || {}) } }), env);
let n = 0, bad = 0;
const ok = (c, m) => { n++; if (!c) { bad++; console.log('FAIL', m); } };
const E = { 'x-encryption-version': '4', 'x-model-pub-key': 'aa', 'x-client-pub-key': 'bb' };
const sealed = (hex = 'ab'.repeat(700)) => JSON.stringify({ model: 'z-ai/glm-5.3-flash', encrypted_request: hex, stream: true });
const chat = async (A, ip) => { const r = await call('/v1/chat/completions', { method: 'POST', headers: { ...A, ...E }, body: sealed() }, ip); const t = await r.text(); return { r, t }; };
const acctOf = async key => { const h = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('sealmind-acct:' + key))); return [...h.slice(0, 16)].map(b => b.toString(16).padStart(2, '0')).join(''); };
const KEY = 'A'.repeat(43), KEY2 = 'B'.repeat(43);

let r = await call('/health'); let h = await r.json();
ok(h.captcha === true && h.turnstileSiteKey === '0xSITE' && h.payments?.to === TREASURY && h.payments.networks.length === 6 && h.payments.networks[0].id === 4663, 'health shows captcha + payments');
ok(Math.abs(h.pricing.perMillionTokens['z-ai/glm-5.3-flash'][1] - 0.75) < 1e-9, 'price = cost x 1.5');
r = await call('/session', { method: 'POST' }); ok(r.status === 403 && (await r.json()).error === 'captcha_required', 'open mode needs captcha');
r = await call('/session', { method: 'POST', headers: { 'X-Turnstile': 'bad' } }); ok(r.status === 403, 'bad captcha refused');
r = await call('/session', { method: 'POST', headers: { 'X-Invite': 'inv-1' } }); ok(r.status === 200, 'invite still works in open mode');
r = await call('/session', { method: 'POST', headers: { 'X-Turnstile': 'good', 'X-Credit-Key': 'short' } }); ok(r.status === 400, 'bad credit key');
r = await call('/session', { method: 'POST', headers: { 'X-Turnstile': 'good', 'X-Credit-Key': KEY } }); let s = await r.json();
ok(r.status === 200 && s.acct === await acctOf(KEY) && s.credits === 0 && s.freeLeft === 2, 'captcha session with credit account');
const A = { Authorization: 'Bearer ' + s.token };

// free messages, metered
let c = await chat(A); ok(c.r.status === 200 && c.r.headers.get('X-SealMind-Remaining') === '1' && c.r.headers.get('X-SealMind-Paid') === '0', 'free message 1');
ok(c.t.split('data:').length - 1 === 11, 'stream passed through whole');
const spent1 = DB.raw.prepare("select n from counters where k like 'spend:free:%'").get().n;
ok(spent1 === Math.ceil(700 / 3.5 * 0.08) + Math.ceil(11 * 0.5), 'free spend estimated from sizes: ' + spent1);
c = await chat(A); ok(c.r.status === 200 && c.r.headers.get('X-SealMind-Remaining') === '0', 'free message 2');
c = await chat(A); ok(c.r.status === 429 && JSON.parse(c.t).error === 'free_limit_reached', 'free limit, no credits');

// long answer is cut
sseChunks = 500; c = await chat({ Authorization: 'Bearer ' + (await (await call('/session', { method: 'POST', headers: { 'X-Turnstile': 'good' } }, '5.5.5.5')).json()).token }, '5.5.5.5');
ok(c.t.split('data:').length - 1 <= 52, 'answer cut after MAX_OUT_CHUNKS'); sseChunks = 10;

// payment
const acct = await acctOf(KEY);
const word = x => x.toLowerCase().replace(/^0x/, '').padStart(64, '0');
function addTx(hash, { amount = 5_000_000, to = TREASURY, tag = acct, status = '0x1', block = 90, chainId = '0xa4b1', token = USDC } = {}) {
  const input = '0xa9059cbb' + word(to) + amount.toString(16).padStart(64, '0') + tag;
  txs[hash] = { tx: { hash, from: PAYER, to: token, input, chainId, blockNumber: '0x' + block.toString(16) },
    rc: { status, blockNumber: '0x' + block.toString(16), logs: [{ address: token, topics: ['0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef', '0x' + word(PAYER), '0x' + word(to)], data: '0x' + amount.toString(16).padStart(64, '0') }] } };
}
const claim = (hash, AA = A, ip) => call('/credits/claim', { method: 'POST', headers: { ...AA, 'content-type': 'application/json' }, body: JSON.stringify({ tx: hash }) }, ip);
const H = i => '0x' + String(i).repeat(64).slice(0, 64);
addTx(H(1));
r = await claim(H(1)); let j = await r.json(); ok(r.status === 200 && j.added === 5_000_000 && j.credits === 5_000_000, 'USDC payment added');
r = await claim(H(1)); ok(r.status === 409 && (await r.json()).error === 'already_added', 'same tx twice refused');
addTx(H(2), { to: PAYER }); r = await claim(H(2)); ok((await r.json()).error === 'wrong_receiver', 'wrong receiver');
addTx(H(3), { tag: await acctOf(KEY2) }); r = await claim(H(3)); ok((await r.json()).error === 'other_account', 'payment tagged for another account');
addTx(H(4), { block: 99 }); r = await claim(H(4)); ok(r.status === 202 && (await r.json()).error === 'pending', 'waits for confirmations');
addTx(H(5), { status: '0x0' }); r = await claim(H(5)); ok((await r.json()).error === 'tx_failed', 'failed tx');
addTx(H(6), { amount: 500_000 }); r = await claim(H(6)); ok((await r.json()).error === 'amount_out_of_range', 'below minimum');
addTx(H(7), { token: '0x3333333333333333333333333333333333333333' }); r = await claim(H(7)); ok((await r.json()).error === 'wrong_receiver', 'other token');
addTx(H(8), { chainId: '0x1' }); r = await claim(H(8)); ok((await r.json()).error === 'wrong_chain', 'other chain');
r = await claim('0x12'); ok(r.status === 400, 'bad hash');
{ const s2 = await (await call('/session', { method: 'POST', headers: { 'X-Turnstile': 'good', 'X-Credit-Key': KEY2 } }, '6.6.6.6')).json();
  r = await claim(H(1), { Authorization: 'Bearer ' + s2.token }, '6.6.6.6'); ok(r.status === 409, 'other account cannot take a claimed tx'); }

// ETH payment: 0.002 ETH at $3000 = $6
const ethTx = (hash, { data = '0x' + acct, value = 2n * 10n ** 15n, to = TREASURY } = {}) => {
  txs[hash] = { tx: { hash, from: PAYER, to, input: data, value: '0x' + value.toString(16), chainId: '0xa4b1', blockNumber: '0x5a' }, rc: { status: '0x1', blockNumber: '0x5a', logs: [] } };
};
ethTx(H(9)); r = await claim(H(9)); j = await r.json(); ok(r.status === 200 && j.added === 6_000_000 && j.credits === 11_000_000, 'ETH payment added at feed price: ' + JSON.stringify(j));
ethTx('0x' + 'a'.repeat(64), { data: '0x' + await acctOf(KEY2) }); r = await claim('0x' + 'a'.repeat(64)); ok((await r.json()).error === 'other_account', 'ETH for another account');
ethTx('0x' + 'b'.repeat(64), { data: '0x' }); r = await claim('0x' + 'b'.repeat(64)); ok((await r.json()).error === 'not_a_sealmind_payment', 'ETH without account id');
ethTx('0x' + 'c'.repeat(64), { value: 10n ** 14n }); r = await claim('0x' + 'c'.repeat(64)); ok((await r.json()).error === 'amount_out_of_range', 'ETH too small');
// Robinhood Chain ETH (price from the Arbitrum feed)
rhTxs[H(1)] = { tx: { hash: H(1), from: PAYER, to: TREASURY, input: '0x' + acct, value: '0x' + (10n ** 15n).toString(16), chainId: '0x1237', blockNumber: '0x5a' }, rc: { status: '0x1', blockNumber: '0x5a', logs: [] } };
r = await call('/credits/claim', { method: 'POST', headers: { ...A, 'content-type': 'application/json' }, body: JSON.stringify({ tx: H(1), chain: 4663 }) });
j = await r.json(); ok(r.status === 200 && j.added === 3_000_000 && j.credits === 14_000_000, 'Robinhood Chain ETH payment (same hash as an Arbitrum one is fine): ' + JSON.stringify(j));
r = await call('/credits/claim', { method: 'POST', headers: { ...A, 'content-type': 'application/json' }, body: JSON.stringify({ tx: H(1), chain: 4663 }) }); ok(r.status === 409, 'Robinhood tx once');
r = await call('/credits/claim', { method: 'POST', headers: { ...A, 'content-type': 'application/json' }, body: JSON.stringify({ tx: H(1), chain: 1 }) }); ok(r.status === 400, 'unknown chain');
// Base USDC
{ const BUSDC = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', hb = '0x' + 'd'.repeat(64);
  addTx(hb, { token: BUSDC, chainId: '0x2105' }); rhTxs[hb] = txs[hb]; delete txs[hb];
  r = await call('/credits/claim', { method: 'POST', headers: { ...A, 'content-type': 'application/json' }, body: JSON.stringify({ tx: hb, chain: 8453 }) });
  j = await r.json(); ok(r.status === 200 && j.added === 5_000_000, 'Base USDC payment: ' + JSON.stringify(j));
  // Arbitrum USDC address sent on Base is not accepted
  const hc = '0x' + 'e'.repeat(64); addTx(hc, { chainId: '0x2105' }); rhTxs[hc] = txs[hc]; delete txs[hc];
  r = await call('/credits/claim', { method: 'POST', headers: { ...A, 'content-type': 'application/json' }, body: JSON.stringify({ tx: hc, chain: 8453 }) });
  ok((await r.json()).error === 'wrong_receiver', 'wrong token on Base');
  // ETH on Polygon is not a thing here
  const hp = '0x' + 'f'.repeat(64); rhTxs[hp] = { tx: { hash: hp, from: PAYER, to: TREASURY, input: '0x' + acct, value: '0x1', chainId: '0x89', blockNumber: '0x5a' }, rc: { status: '0x1', blockNumber: '0x5a', logs: [] } };
  r = await call('/credits/claim', { method: 'POST', headers: { ...A, 'content-type': 'application/json' }, body: JSON.stringify({ tx: hp, chain: 137 }) });
  ok((await r.json()).error === 'not_a_sealmind_payment', 'no native payments on Polygon'); }
r = await call('/price'); ok((await r.json()).ethUsd === 3000, 'price endpoint');

// paid message after free is used
c = await chat(A); ok(c.r.status === 200 && c.r.headers.get('X-SealMind-Paid') === '1', 'paid message with credits');
const cost = Math.ceil(700 / 3.5 * 0.08) + Math.ceil(11 * 0.5);
r = await call('/credits', { headers: A }); j = await r.json();
ok(j.credits === 19_000_000 - Math.ceil(cost * 1.5), 'charged cost x markup: ' + (19_000_000 - j.credits));
ok(DB.raw.prepare("select n from counters where k like 'spend:paid:%'").get().n === cost, 'paid spend tracked apart');

// free pool cap
env.SPEND_CAP_USD = '0.000001';
{ const s3 = await (await call('/session', { method: 'POST', headers: { 'X-Turnstile': 'good' } }, '7.7.7.7')).json();
  c = await chat({ Authorization: 'Bearer ' + s3.token }, '7.7.7.7'); ok(c.r.status === 429 && JSON.parse(c.t).error === 'free_pool_empty', 'free pool cap stops free messages'); }
c = await chat(A); ok(c.r.status === 200 && c.r.headers.get('X-SealMind-Paid') === '1', 'credits still work when free pool is empty');
env.SPEND_CAP_USD = '5';

// upstream key problem → status
upStatus = 402;
{ const s4 = await (await call('/session', { method: 'POST', headers: { 'X-Turnstile': 'good' } }, '8.8.8.8')).json();
  c = await chat({ Authorization: 'Bearer ' + s4.token }, '8.8.8.8'); ok(c.r.status === 502, 'upstream 402 → 502');
  r = await call('/credits', { headers: { Authorization: 'Bearer ' + s4.token } }, '8.8.8.8'); ok((await r.json()).freeLeft === 2, 'failed call not counted'); }
{ let w; await worker.scheduled({}, env, { waitUntil: p => { w = p; } }); await w; }
let st = JSON.parse(DB.raw.prepare("select v from meta where k = 'status'").get().v); ok(st.aiAccount === 'problem' && st.upstream === 'down', 'cron sees problems');
upStatus = 200;
r = await call('/status'); j = await r.json(); ok(j.aiAccount === 'problem' && j.at, '/status shows last check');

// closed mode still invite only
r = await worker.fetch(new Request('https://relay.test/session', { method: 'POST', headers: { Origin: O, 'X-Turnstile': 'good' } }), { ...env, ACCESS_MODE: 'closed' });
ok(r.status === 403, 'closed mode ignores captcha');
// payments off without treasury
r = await worker.fetch(new Request('https://relay.test/health'), { ...env, TREASURY: '' }); ok((await r.json()).payments === null, 'payments off without treasury');


// developer API keys: "smk_" + credit key, no Origin, credits only
{
  const api = (key, body, path = '/v1/chat/completions', method = 'POST') => worker.fetch(new Request('https://relay.test' + path,
    { method, headers: { Authorization: 'Bearer ' + key, 'CF-Connecting-IP': '9.9.9.9', ...(method === 'POST' ? E : {}) }, body: method === 'POST' ? body : undefined }), env);
  let x = await api('smk_short', sealed()); ok(x.status === 401 && (await x.json()).error === 'bad_api_key', 'bad API key refused');
  x = await api('smk_' + KEY2, sealed()); ok(x.status === 402 && (await x.json()).error === 'credits_required', 'API key without credits → 402');
  const before = (await (await api('smk_' + KEY, null, '/credits', 'GET')).json()).credits;
  ok(typeof before === 'number' && before > 0, 'API key reads balance');
  x = await api('smk_' + KEY, sealed()); await x.text(); ok(x.status === 200 && x.headers.get('X-SealMind-Paid') === '1', 'API key chat is paid');
  const after = (await (await api('smk_' + KEY, null, '/credits', 'GET')).json()).credits;
  ok(before - after === Math.ceil(cost * 1.5), 'API stream charged like chat');
  // non-stream answer: charged from its size, not from SSE records
  x = await api('smk_' + KEY, JSON.stringify({ model: 'z-ai/glm-5.3-flash', encrypted_request: 'ab'.repeat(700), stream: false })); const tx = await x.text();
  const after2 = (await (await api('smk_' + KEY, null, '/credits', 'GET')).json()).credits;
  const want = Math.ceil((Math.ceil(700 / 3.5 * 0.08) + Math.ceil(Buffer.byteLength(tx) / 7 * 0.5)) * 1.5);
  ok(after - after2 === want, 'non-stream charged by size: ' + (after - after2) + ' vs ' + want);
  x = await api('smk_' + KEY, null, '/v1/signature/chatcmpl-1', 'GET'); ok(x.status !== 401, 'API key can fetch signatures');
  env.API_RPM = '1';
  x = await api('smk_' + KEY, sealed()); ok(x.status === 429 && (await x.json()).error === 'rate_limited', 'API rate limit');
  delete env.API_RPM;
  ok(DB.raw.prepare("select count(*) c from counters where k like 'q:%9.9.9.9%'").get().c === 0, 'API never touches free quota');
}

// public proof log
{
  for (let i = 0; i < 12; i++) { let w; await worker.scheduled({}, env, { waitUntil: p => { w = p; } }); await w; }
  const pl = await (await call('/proof-log')).json();
  ok(pl.entries.length === 10 && pl.checkedAt > 0, 'proof log: gateway + model per model, no duplicates: ' + pl.entries.length);
  ok(pl.entries.every(e => /^[0-9a-f]+$/.test(e.compose) && /^[0-9a-f]+$/.test(e.signer)), 'proof log keeps only hex values');
  ok(/Not verified by the relay/.test(pl.note), 'proof log says what it is');
}

// blocking a key for abuse
{
  env.BLOCKED_ACCTS = await acctOf(KEY);
  let x = await call('/session', { method: 'POST', headers: { 'X-Turnstile': 'good', 'X-Credit-Key': KEY } }); ok(x.status === 403 && (await x.json()).error === 'key_blocked', 'blocked key: no session');
  x = await worker.fetch(new Request('https://relay.test/v1/chat/completions', { method: 'POST', headers: { Authorization: 'Bearer smk_' + KEY, ...E }, body: sealed() }), env);
  ok(x.status === 401, 'blocked key: API refused');
  delete env.BLOCKED_ACCTS;
}
console.log(`${n - bad}/${n} checks passed`);
process.exit(bad ? 1 : 0);
