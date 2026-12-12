# SealMind relay

The Cloudflare Worker behind [sealmind.tech](https://sealmind.tech). It sits between the browser and NEAR AI Cloud and **only forwards sealed (end-to-end encrypted) requests**.

```
browser ──(E2EE v4: whole request sealed to the attested model key)──▶ relay ──(+ API key)──▶ cloud-api.near.ai ──▶ model enclave
```

The browser checks the gateway and model attestation itself (hardware report, GPU evidence, model signing key), then encrypts the full request to the model key (X25519 + XChaCha20-Poly1305, E2EE v4). The relay forwards ciphertext and adds the API key, which never reaches the browser. After each answer the browser checks the enclave's signature over the exact request and response bytes.

Single file (`worker.js`), no build step. This is the code that runs in production.

## What the relay can and cannot see

| Sees | Never sees |
|---|---|
| model name, message size and time | message content (sealed) |
| session token or API key | AI answers (sealed) |
| hashed IP tag for the free limit | your IP in clear (only an HMAC tag) |
| credit account id and balance | your chat history (stays in your browser) |

It does not log or store message bodies. It refuses any chat request that is not sealed.

## Endpoints

| Path | Purpose |
|---|---|
| `GET /health` | status, mode, models, prices, payment networks |
| `GET /status` | service status from the cron check |
| `GET /proof-log` | latest enclave reports as served by the provider (verify them yourself) |
| `POST /session` | short-lived token. Open mode needs a Turnstile token, closed mode an invite code |
| `POST /v1/chat/completions` | sealed requests only. Free messages first, then credits |
| `GET /v1/attestation/report` | public pass-through, no key sent upstream |
| `GET /v1/model/{id}` | public pass-through, allowed models only |
| `GET /v1/signature/{id}` | answer signature, session needed |
| `GET /credits` · `POST /credits/claim` | credit balance, add an on-chain payment by transaction hash |
| `GET /price` | ETH/USD price used for ETH payments |

API keys (`smk_…`) work as the bearer token for the chat and signature endpoints and use credits only.

## Guards

- CORS and Origin allowlist (`ALLOWED_ORIGINS`). Fixed upstream, not an open proxy.
- Model allowlist (`ALLOWED_MODELS`): only models run in a TEE with model attestation and E2EE.
- Plaintext chat refused: the outer body may contain only `model`, `encrypted_request`, `stream`, with E2EE v4 headers.
- Request and response headers rebuilt from allowlists. Cookies and session tokens never go upstream.
- Free limit per person per UTC day (`FREE_DAILY`) and a daily free spend cap for everyone (`SPEND_CAP_USD`).
- API rate limit per key (`API_RPM`), body size cap, long answers cut (`MAX_OUT_CHUNKS`).
- Blocked regions (`BLOCKED_COUNTRIES`, `BLOCKED_REGIONS`), kill switch `RELAY_ENABLED=false`.
- Failed upstream calls do not use a free message.

## Credits

ETH or USDC on several networks (`NETWORKS`), sent to `TREASURY` with the credit account id attached. The relay checks the transaction on chain before adding the amount. The browser-made credit key is never stored here, only its hash. Paid messages are charged after the answer ends, from an estimate based on sizes (the relay cannot read sealed answers).

## Config

Secrets (dashboard → Worker → Settings → Variables and Secrets → type **Secret**):

- `NEAR_API_KEY`: provider API key (set a spend limit there)
- `SESSION_SECRET`: long random string
- `INVITE_CODE`: code for closed mode
- `TURNSTILE_SECRET`: Cloudflare Turnstile secret for open mode

Bindings: D1 `DB` (recommended) or KV `QUOTA`. All vars are optional, defaults are at the top of `worker.js`.

## Test

```bash
node test.mjs         # offline checks, mocked upstream
node test-d1.mjs      # credits, payments and API keys with an in-memory database
node serve-local.mjs  # local dev server on :8787
```

## Report a security issue

hello@sealmind.tech
