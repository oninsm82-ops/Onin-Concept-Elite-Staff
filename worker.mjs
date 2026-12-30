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

// Narrow, read-only delivery for explicitly verified Quirino senders. Never acknowledge the general inbox here.
const mentionTag = /(?:^|[\s,;:(!?])@(?:oninconceptelitestaff|oninstaff)(?=$|[\s,;:!?) ]|\.(?![\p{L}\p{N}_]))/iu;
function direct(message) {
  if (!message || typeof message.text !== "string" || message.is_echo || message.is_deleted ||
      message.is_unsupported || message.is_forwarded || message.forwarded || message.quick_reply ||
      message.is_bot_message || !["standby","messaging"].includes(message.onin_meta_channel ?? "messaging")) return false;
  return Boolean(message.text.trim()) && message.text.length<=12000;
}
function tagged(message) {
  if (!direct(message)) return false;
  return message.text.split("\n").some(line => !/^\s*[>"'“‘~—]/u.test(line) && mentionTag.test(line)) &&
    /[\p{L}\p{N}]/u.test(message.text.replace(/@(?:oninconceptelitestaff|oninstaff)/gi, ""));
}

async function mentions(request, env) {
  if (!env.ONIN_BRIDGE_TOKEN || !matchesSecret(request.headers.get("Authorization"), "Bearer "+env.ONIN_BRIDGE_TOKEN))
    return text("Forbidden",403);
  if (request.method !== "POST") return text("Method not allowed",405);
  const page = env.ONIN_META_PAGE_ID;
  if (!page || !env.ONIN_DB) return text("Wrong inbox",403);
  const body = await readBody(request);
  if (!body || body.length>1024) return text("Invalid selector",400);
  let options;
  try { options=JSON.parse(new TextDecoder().decode(body)); } catch { return text("Invalid selector",400); }
  const {sender:selector,since,until} = options ?? {};
  const secondary = selector === "secondary";
  let sender = selector;
  if (secondary) {
    // This slot is disabled until its Page-scoped binding has been verified and configured privately.
    const binding = /^([0-9]{1,25})\/([0-9]{1,25})$/.exec(env.ONIN_SECONDARY_SENDER ?? "");
    if (!binding || binding[1] !== page || binding[2] === page) return text("Sender not configured",403);
    sender = binding[2];
  }
  if (typeof sender !== "string" || !/^[0-9]{1,25}$/.test(sender) || !Number.isSafeInteger(since) || since<0 ||
      (until != null && (!Number.isSafeInteger(until) || until<since)))
    return text("Invalid selector",400);
  const digest = await crypto.subtle.digest("SHA-256",encoder.encode(page+"/"+sender));
  const fingerprint = Array.from(new Uint8Array(digest), x=>x.toString(16).padStart(2,"0")).join("");
  const primary = matchesSecret(fingerprint,env.ONIN_ASSIGNED_SENDER_SHA256);
  if (!/^[0-9a-f]{64}$/.test(env.ONIN_ASSIGNED_SENDER_SHA256 ?? "") ||
      (secondary ? primary : !primary))
    return text("Sender not configured",403);
  const now=Date.now();
  // A separate, authenticated request is issued only for an active, delivered proof.
  // No other inbox is read or acknowledged. Only the workstation can link a reply to a job.
  const feedback = options.mode === "proof_reply";
  if (options.mode != null && !feedback) return text("Invalid mode",400);
  if (feedback && (!Number.isSafeInteger(options.proof_ms) || options.proof_ms<=0 ||
        options.proof_ms>=since || since>now || !Number.isSafeInteger(until) ||
        until>now+60000 || until-since>86400000)) return text("Invalid proof window",400);
  const narrow = feedback ? "" :
    "AND (instr(lower(json_extract(message,'$.text')), '@oninconceptelitestaff')>0 "+
    "OR instr(lower(json_extract(message,'$.text')), '@oninstaff')>0) ";
  const { results } = await env.ONIN_DB.prepare(
    "SELECT page,mid,psid,sent_ms,message FROM meta_inbox WHERE page=? AND psid=? "+
    "AND sent_ms>=? AND sent_ms<=? AND imported=0 AND message IS NOT NULL "+
    narrow+
    "ORDER BY sent_ms DESC,mid DESC LIMIT 50"
  ).bind(page,sender,Math.max(now-86400000,since),Math.min(now,until??now)).all();
  const rows=[];
  for (const row of results.reverse()) {
    const m=JSON.parse(row.message);
    if (m.mid!==row.mid || !direct(m)) continue;
    if (feedback) {
      // The tagged stream owns all commands. Quoted or malformed mentions cannot fall through.
      if (/@(?:oninconceptelitestaff|oninstaff)/i.test(m.text) ||
          /^\s*[>"'“‘~—]/u.test(m.text) || /^\s*LAYOUT NOW ON PROGRESS\s*$/i.test(m.text)) continue;
    } else if (!tagged(m)) continue;
    rows.push({page,mid:row.mid,psid:sender,sent_ms:row.sent_ms,
      message:JSON.stringify({mid:row.mid,text:m.text,onin_meta_channel:m.onin_meta_channel??"messaging",
        attachments:(Array.isArray(m.attachments) ? m.attachments : []).map(a=>({type:a?.type??"other"}))})});
  }
  return Response.json(rows,{headers:{...noCache,"X-ONIN-Filter":"paired-replies-v2"}});
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname === "/webhook") return await webhook(request, url, env);
      if (url.pathname === "/onin/mentions") return await mentions(request,env);
      if (url.pathname === "/onin/inbox") return await inbox(request, env);
      return text("Not found", 404);
    } catch {
      return text("Receiver unavailable", 503);
    }
  },
};
