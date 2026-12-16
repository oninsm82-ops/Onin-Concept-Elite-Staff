const encoder = new TextEncoder();
const maxBodyBytes = 1024 * 1024;
const importBatchSize = 5;
const noCache = { "Cache-Control": "no-store" };

function text(body, status = 200) {
  return new Response(body, { status, headers: noCache });
}

function matchesSecret(received, expected) {
  if (!received || !expected) return false;
  const a = encoder.encode(received);
  const b = encoder.encode(expected);
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a[i] ^ b[i];
  return difference === 0;
}

async function readBody(request) {
  const reader = request.body?.getReader();
  if (!reader) return new Uint8Array();
  const chunks = [];
  let length = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.length;
    if (length > maxBodyBytes) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  return bytes;
}

async function validSignature(body, header, secret) {
  if (!/^sha256=[0-9a-f]{64}$/i.test(header ?? "")) return false;
  const signature = Uint8Array.from(header.slice(7).match(/../g), (byte) => parseInt(byte, 16));
  const key = await crypto.subtle.importKey("raw", encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  return crypto.subtle.verify("HMAC", key, signature, body);
}

function* messages(payload, page) {
  if (payload?.object !== "page" || !Array.isArray(payload.entry)) return;
  for (const entry of payload.entry) {
    if (entry?.id !== page) continue;
    const channels = [["messaging", entry.messaging], ["standby", entry.standby]];
    for (const [channel, events] of channels) {
      if (!Array.isArray(events)) continue;
      for (const event of events) {
        const message = event?.message;
        const psid = event?.sender?.id;
        if (event?.recipient?.id !== page || message?.is_echo ||
            typeof psid !== "string" || !/^[0-9]+$/.test(psid) ||
            typeof message?.mid !== "string" || !message.mid) continue;
        const sentMs = Number.isSafeInteger(event.timestamp) ? event.timestamp : null;
        const stored = channel === "standby" ? { ...message, onin_meta_channel: "standby" } : message;
        yield [page, message.mid, psid, sentMs, JSON.stringify(stored)];
      }
    }
  }
}

async function webhook(request, url, env) {
  if (request.method === "GET") {
    const query = url.searchParams;
    const challenge = query.get("hub.challenge");
    const token = query.get("hub.verify_token");
    if (query.get("hub.mode") === "subscribe" && challenge &&
        matchesSecret(token, env.ONIN_META_VERIFY_TOKEN)) return text(challenge);
    return text("Verification failed", 403);
  }
  if (request.method !== "POST") return text("Method not allowed", 405);
  if (!env.ONIN_META_APP_SECRET || !env.ONIN_META_PAGE_ID || !env.ONIN_DB) {
    return text("Receiver unavailable", 503);
  }
  const body = await readBody(request);
  if (!body) return text("Request too large", 413);
  if (!(await validSignature(body, request.headers.get("X-Hub-Signature-256"), env.ONIN_META_APP_SECRET))) {
    return text("Invalid signature", 403);
  }
  let payload;
  try {
    payload = JSON.parse(new TextDecoder().decode(body));
  } catch {
    return text("Invalid payload", 400);
  }
  const put = env.ONIN_DB.prepare(`
    INSERT INTO meta_inbox (page, mid, psid, sent_ms, message)
    VALUES (?, ?, ?, ?, ?) ON CONFLICT (page, mid) DO NOTHING
  `);
  const inserts = Array.from(messages(payload, env.ONIN_META_PAGE_ID), (values) => put.bind(...values));
  if (inserts.length) await env.ONIN_DB.batch(inserts);
  return text("OK");
}

async function inbox(request, env) {
  const token = env.ONIN_BRIDGE_TOKEN;
  if (!token || !matchesSecret(request.headers.get("Authorization"), `Bearer ${token}`)) {
    return text("Forbidden", 403);
  }
  if (!env.ONIN_META_PAGE_ID || !env.ONIN_DB) return text("Inbox unavailable", 503);
  const page = env.ONIN_META_PAGE_ID;
  if (request.method === "GET") {
    const { results } = await env.ONIN_DB.prepare(`
      SELECT page, mid, psid, sent_ms, message FROM meta_inbox
      WHERE page = ? AND imported = 0 ORDER BY sent_ms, mid LIMIT ?
    `).bind(page, importBatchSize).all();
    return Response.json(results, { headers: noCache });
  }
  if (request.method !== "POST") return text("Method not allowed", 405);
  const body = await readBody(request);
  if (!body) return text("Request too large", 413);
  let payload;
  try {
    payload = JSON.parse(new TextDecoder().decode(body));
  } catch {
    return text("Invalid payload", 400);
  }
  const { mids } = payload ?? {};
  if (payload?.page !== page || !Array.isArray(mids) || !mids.length ||
      mids.length > importBatchSize || mids.some((mid) => typeof mid !== "string" || !mid)) {
    return text("Invalid acknowledgement", 400);
  }
  const acknowledge = env.ONIN_DB.prepare(`
    UPDATE meta_inbox SET imported = 1, message = NULL WHERE page = ? AND mid = ? AND imported = 0
  `);
  await env.ONIN_DB.batch(mids.map((mid) => acknowledge.bind(page, mid)));
  return text("OK");
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/webhook") return await webhook(request, url, env);
      if (url.pathname === "/onin/inbox") return await inbox(request, env);
      return text("Not found", 404);
    } catch {
      return text("Receiver unavailable", 503);
    }
  },
};
