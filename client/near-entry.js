// SealMind browser client for NEAR AI Cloud (bundled into site/assets/near.js).
// Verifies the gateway and model attestation in this browser, seals each request to the
// attested model key (E2EE v4), sends it through the SealMind relay, opens the answer here,
// then checks the enclave's signature over the exact request and response bytes.
import { InferenceClient } from '@nearai/inference-sdk';

const short = h => (h ? String(h).slice(0, 10) + '…' + String(h).slice(-6) : '—');

function summarize(r) {
  const g = r.gateway, m = r.models;
  return {
    at: r.verifiedAt,
    gateway: { tcb: g.tcbStatus, signer: short(g.signer?.signingAddress), compose: short(g.deployment?.runtimeMeasurements?.composeHash) },
    models: m.map(x => ({
      tcb: x.tcbStatus,
      gpu: x.gpuEvidence,
      key: short(x.signingPublicKey),
      compose: short(x.deployment?.runtimeMeasurements?.composeHash),
      os: short(x.deployment?.runtimeMeasurements?.osImageHash),
    })),
  };
}

export function create({ relay, token }) {
  const client = new InferenceClient({
    baseUrl: relay.replace(/\/$/, '') + '/v1',
    apiKey: token, // SealMind session token. The relay swaps it for the real key.
    e2ee: true,
    e2eeVersion: 4,
    responseCacheTimeToLiveMs: 10 * 60 * 1000,
  });
  return {
    async verify(model, force) {
      const r = await client.verify(model, force ? { forceRefresh: true } : undefined);
      return summarize(r);
    },
    // onDelta(text) for each piece. Returns { id, text, usage }.
    async chat({ model, messages, onDelta, signal, maxTokens = 1200 }) {
      const stream = await client.chat.completions.create(
        { model, messages, stream: true, stream_options: { include_usage: true }, max_tokens: maxTokens },
        signal ? { signal } : undefined,
      );
      let id = null, text = '', usage = null;
      for await (const ch of stream) {
        if (ch.id) id = ch.id;
        const d = ch.choices?.[0]?.delta?.content;
        if (d) { text += d; onDelta?.(d, text); }
        if (ch.usage) usage = ch.usage;
      }
      return { id, text, usage };
    },
    async verifyAnswer(id) {
      const v = await client.verifyResponse(id);
      return { kind: v.signatureKind, id: v.id };
    },
  };
}

window.SMNear = { create };
