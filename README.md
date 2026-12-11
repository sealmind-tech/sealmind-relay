# SealMind relay

Cloudflare Worker that sits between the SealMind web app and Tinfoil.

```
browser ──(EHBP: body sealed to the attested enclave key)──▶ relay ──(+ API key)──▶ Tinfoil router ──▶ enclave
```

The browser verifies the enclave's attestation and seals every request body with EHBP
(HPKE, MLKEM768-X25519 when the enclave endorses it). The relay only forwards ciphertext and
adds the Tinfoil API key, which never reaches the browser.

## What the relay can and can't see

| Sees | Never sees |
|---|---|
| method, path, headers, body size, time | message content (sealed) |
| hashed IP tag (for the free limit) | model answers (sealed) |
| which Tinfoil host is used | the IP in clear (only an HMAC tag is stored, 48 h) |

It does not log or store bodies. Note: because answers are sealed, the relay can't count
tokens per user. Billing per token needs usage data from Tinfoil (open question).

## Endpoints

| Path | Purpose |
|---|---|
| `GET /health` | status, mode |
| `POST /session` | short-lived token (1 h), bound to the caller's IP tag. Closed mode needs `X-Invite` |
| `POST /v1/chat/completions` | sealed proxy, counted (free: 10 per UTC day) |
| `GET /v1/models` | sealed proxy, not counted |
| `GET /.well-known/tinfoil-attestation?nonce=&enclave=` | attestation relay (Tinfoil hosts only) |
| `GET /router-attestation?nonce=[&exclude=]` | router attestation relay |

## Guards

- CORS and Origin check: only `sealmind.tech`, `www.sealmind.tech`, `sealmind-site.pages.dev`.
- Upstream allowlist: `https://*.tinfoil.sh`, default port, no user info. Not an open proxy.
- Request headers are rebuilt from an allowlist; cookies and the session token are dropped.
- Blocked regions (draft list, needs legal review): CU, IR, KP, SY, UA-43, UA-40, UA-14, UA-09 → 451.
- Body cap 1 MB, kill switch `RELAY_ENABLED=false`, `ACCESS_MODE=closed` until resale is allowed.

## Config

Secrets (Cloudflare dashboard → Worker → Settings → Variables and Secrets → type *Secret*):

- `TINFOIL_API_KEY` — from dash.tinfoil.sh
- `SESSION_SECRET` — long random string
- `INVITE_CODE` — for closed testing

KV binding `QUOTA`. Vars: `RELAY_ENABLED`, `ACCESS_MODE`, `FREE_DAILY`, `ALLOWED_ORIGINS`,
`BLOCKED_COUNTRIES`, `BLOCKED_REGIONS`, `MAX_BODY_BYTES`, `SESSION_TTL_SEC`.

## Test

```bash
node test.mjs
```

25 offline checks with a mocked upstream and in-memory KV.

## Browser side (next step)

```js
import { RouterHTTPClient, OpenAIClient, attestationRelay, routerAttestationRelay } from 'tinfoil';
const RELAY = 'https://relay.sealmind.tech';
const router = await RouterHTTPClient.create({
  transport: { kind: 'ehbp', proxyURL: RELAY },
  fetchAttestation: attestationRelay(RELAY),
  fetchRouterAttestation: routerAttestationRelay(RELAY),
  userCacheSecret: perUserSecret, // scope prompt cache to each user
});
const ai = new OpenAIClient(router, { bearerToken: sessionToken });
```
