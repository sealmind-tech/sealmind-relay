// Offline tests for worker.js: mocked upstream fetch + in-memory KV.
import worker from './worker.js';
import assert from 'node:assert/strict';

const kv = new Map();
const env = {
  QUOTA: { get: async k => kv.get(k) ?? null, put: async (k, v) => { kv.set(k, v); } },
  TINFOIL_API_KEY: 'tk_test_upstream', SESSION_SECRET: 'sess_secret_test', INVITE_CODE: 'invite-123',
};
const O = 'https://sealmind.tech';
const calls = [];
const realFetch = globalThis.fetch;
globalThis.fetch = async (url, init = {}) => {
  const h = new Headers(init.headers);
  let body = null;
  if (init.body) body = new Uint8Array(await new Response(init.body).arrayBuffer());
  calls.push({ url: String(url), method: init.method || 'GET', headers: Object.fromEntries(h), body });
  if (String(url).includes('router-attestation')) return new Response('DOC', { status: 200, headers: { 'Tinfoil-Router-Host': 'router1.inf.tinfoil.sh', 'Set-Cookie': 'x=1' } });
  if (String(url).includes('tinfoil-attestation')) return new Response('ADOC', { status: 200 });
  return new Response(body || 'models', { status: 200, headers: { 'Content-Type': 'application/octet-stream', 'Ehbp-Response-Nonce': 'abcd', 'X-Internal': 'secret' } });
};

const R = (path, init = {}, ip = '1.2.3.4', cf) => {
  const req = new Request('https://relay.sealmind.tech' + path, { ...init, headers: { Origin: O, 'CF-Connecting-IP': ip, ...(init.headers || {}) } });
  if (cf) Object.defineProperty(req, 'cf', { value: cf });
  return worker.fetch(req, env);
};
let n = 0; const ok = (name) => { n++; console.log('ok', n, name); };

// health
let r = await R('/health'); assert.equal(r.status, 200); ok('health');
// preflight CORS
r = await R('/v1/chat/completions', { method: 'OPTIONS' });
assert.equal(r.status, 204); assert.equal(r.headers.get('access-control-allow-origin'), O);
assert.match(r.headers.get('access-control-allow-headers'), /Ehbp-Encapsulated-Key/); ok('preflight');
// other origin blocked
r = await worker.fetch(new Request('https://relay/session', { method: 'POST', headers: { Origin: 'https://evil.example' } }), env);
assert.equal(r.status, 403); ok('foreign origin 403');
// closed mode: session needs invite
r = await R('/session', { method: 'POST' }); assert.equal(r.status, 403); ok('no invite 403');
r = await R('/session', { method: 'POST', headers: { 'X-Invite': 'wrong' } }); assert.equal(r.status, 403); ok('wrong invite 403');
r = await R('/session', { method: 'POST', headers: { 'X-Invite': 'invite-123' } }); assert.equal(r.status, 200);
const { token } = await r.json(); assert.ok(token.includes('.')); ok('session token');
// region block
r = await R('/session', { method: 'POST', headers: { 'X-Invite': 'invite-123' } }, '5.5.5.5', { country: 'KP' }); assert.equal(r.status, 451); ok('country 451');
r = await R('/session', { method: 'POST', headers: { 'X-Invite': 'invite-123' } }, '5.5.5.5', { country: 'UA', regionCode: '43' }); assert.equal(r.status, 451); ok('region 451');
r = await R('/session', { method: 'POST', headers: { 'X-Invite': 'invite-123' } }, '5.5.5.5', { country: 'UA', regionCode: '30' }); assert.equal(r.status, 200); ok('other region ok');
// proxy needs token
r = await R('/v1/chat/completions', { method: 'POST', body: 'x' }); assert.equal(r.status, 401); ok('no token 401');
// token from another IP rejected
r = await R('/v1/chat/completions', { method: 'POST', body: 'x', headers: { Authorization: 'Bearer ' + token } }, '9.9.9.9'); assert.equal(r.status, 401); ok('token bound to ip');
// tampered token
r = await R('/v1/chat/completions', { method: 'POST', body: 'x', headers: { Authorization: 'Bearer ' + token.slice(0, -2) + 'AA' } }); assert.equal(r.status, 401); ok('tampered token 401');
// upstream host allowlist
for (const bad of ['https://evil.example', 'http://inference.tinfoil.sh', 'https://inference.tinfoil.sh:8443', 'https://user@inference.tinfoil.sh', 'https://tinfoil.sh.evil.example', 'https://.tinfoil.sh']) {
  r = await R('/v1/chat/completions', { method: 'POST', body: 'x', headers: { Authorization: 'Bearer ' + token, 'X-Tinfoil-Enclave-Url': bad } });
  assert.equal(r.status, 400, bad);
}
ok('upstream allowlist');
// sealed pass-through
calls.length = 0;
const sealed = new Uint8Array([1, 2, 3, 250, 0, 7]);
r = await R('/v1/chat/completions', { method: 'POST', body: sealed, headers: { Authorization: 'Bearer ' + token, 'X-Tinfoil-Enclave-Url': 'https://router1.inf.tinfoil.sh', 'Ehbp-Encapsulated-Key': 'ENC', 'Content-Type': 'application/json', Cookie: 'a=b', 'Tinfoil-SDK': 'js' } });
assert.equal(r.status, 200);
const c = calls[0];
assert.equal(c.url, 'https://router1.inf.tinfoil.sh/v1/chat/completions');
assert.equal(c.headers.authorization, 'Bearer tk_test_upstream');
assert.equal(c.headers['ehbp-encapsulated-key'], 'ENC');
assert.equal(c.headers.cookie, undefined); assert.equal(c.headers['x-tinfoil-enclave-url'], undefined);
assert.deepEqual([...c.body], [...sealed]);
assert.equal(r.headers.get('ehbp-response-nonce'), 'abcd');
assert.equal(r.headers.get('x-internal'), null);
assert.match(r.headers.get('access-control-expose-headers'), /Ehbp-Response-Nonce/);
assert.deepEqual([...new Uint8Array(await r.arrayBuffer())], [...sealed]);
assert.equal(r.headers.get('x-sealmind-remaining'), '9');
ok('sealed body + headers pass through unchanged, key swapped, junk dropped');
// default upstream when header missing
calls.length = 0;
r = await R('/v1/models', { headers: { Authorization: 'Bearer ' + token } }); assert.equal(r.status, 200);
assert.equal(calls[0].url, 'https://inference.tinfoil.sh/v1/models'); ok('default upstream, models not counted');
// quota: 9 left -> use up
for (let i = 0; i < 9; i++) { r = await R('/v1/chat/completions', { method: 'POST', body: 'x', headers: { Authorization: 'Bearer ' + token } }); assert.equal(r.status, 200); }
r = await R('/v1/chat/completions', { method: 'POST', body: 'x', headers: { Authorization: 'Bearer ' + token } });
assert.equal(r.status, 429); assert.match((await r.json()).resetsAt, /T00:00:00Z$/); ok('free limit 10/day');
assert.ok([...kv.keys()].every(k => !k.includes('1.2.3.4'))); ok('ip not stored in clear');
// body size cap
const big = new Uint8Array(1024 * 1024 + 10);
r = await R('/v1/chat/completions', { method: 'POST', body: big, headers: { Authorization: 'Bearer ' + token, 'Content-Length': String(big.length) } });
assert.equal(r.status, 413); ok('big body rejected');
// attestation relays
calls.length = 0;
r = await R('/.well-known/tinfoil-attestation?nonce=00112233445566778899aabbccddeeff&enclave=router1.inf.tinfoil.sh');
assert.equal(r.status, 200); assert.equal(await r.text(), 'ADOC');
assert.equal(calls[0].url, 'https://router1.inf.tinfoil.sh/.well-known/tinfoil-attestation?nonce=00112233445566778899aabbccddeeff');
assert.equal(calls[0].headers.authorization, undefined); ok('attestation relay, no key sent');
r = await R('/.well-known/tinfoil-attestation?nonce=0011&enclave=evil.example'); assert.equal(r.status, 400); ok('attestation relay not open proxy');
r = await R('/router-attestation?nonce=00112233445566778899aabbccddeeff&exclude=a.tinfoil.sh,b.tinfoil.sh');
assert.equal(r.status, 200); assert.equal(r.headers.get('tinfoil-router-host'), 'router1.inf.tinfoil.sh'); assert.equal(r.headers.get('set-cookie'), null);
assert.match(r.headers.get('access-control-expose-headers'), /Tinfoil-Router-Host/); ok('router attestation relay');
// unknown path
r = await R('/v1/embeddings', { method: 'POST', body: 'x' }); assert.equal(r.status, 404); ok('other paths 404');
// kill switch
r = await worker.fetch(new Request('https://relay/session', { method: 'POST', headers: { Origin: O } }), { ...env, RELAY_ENABLED: 'false' }); assert.equal(r.status, 503); ok('kill switch');
// open mode: no invite needed
r = await worker.fetch(new Request('https://relay/session', { method: 'POST', headers: { Origin: O, 'CF-Connecting-IP': '3.3.3.3' } }), { ...env, ACCESS_MODE: 'open' }); assert.equal(r.status, 200); ok('open mode');
// not configured
r = await worker.fetch(new Request('https://relay/session', { method: 'POST', headers: { Origin: O } }), { QUOTA: env.QUOTA }); assert.equal(r.status, 500); ok('missing secrets 500');
console.log(`\nall ${n} checks passed`);
globalThis.fetch = realFetch;
