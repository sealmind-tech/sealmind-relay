// Local dev server: runs worker.js under Node with an in-memory KV. Not deployed.
import http from 'node:http';
import worker from './worker.js';
const kv = new Map();
const env = { QUOTA: { get: async k => kv.get(k) ?? null, put: async (k, v) => { kv.set(k, v); } },
  NEAR_API_KEY: process.env.NEAR_API_KEY || 'sk-dummy', SESSION_SECRET: 'local-secret-0123456789', INVITE_CODE: 'test-invite',
  ALLOWED_ORIGINS: process.env.ORIGINS || 'http://localhost:8931', FREE_DAILY: process.env.FREE_DAILY || '10', ...(process.env.MODELS ? { ALLOWED_MODELS: process.env.MODELS } : {}) };
http.createServer(async (req, res) => {
  const chunks = []; for await (const c of req) chunks.push(c);
  const body = chunks.length ? Buffer.concat(chunks) : undefined;
  const r = new Request('http://localhost:8787' + req.url, { method: req.method, headers: req.headers, body: ['GET','HEAD','OPTIONS'].includes(req.method) ? undefined : body });
  const out = await worker.fetch(r, env);
  const log = `${req.method} ${req.url.slice(0,90)} -> ${out.status}`; console.log(log);
  res.writeHead(out.status, Object.fromEntries(out.headers));
  if (out.body) for await (const c of out.body) res.write(c);
  res.end();
}).listen(8787, () => console.log('relay on 8787'));
