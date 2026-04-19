const MESSAGES_KEY = "messages";
const MAX_MESSAGES = 200;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const SIGNING_INFO = "tiny-chat-session-v1";

function jsonResponse(data, status, corsHeaders) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      ...corsHeaders,
    },
  });
}

function getCorsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowed = env.ALLOWED_ORIGIN || "";
  const headers = {};
  if (origin && origin === allowed) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Access-Control-Allow-Credentials"] = "true";
  } else if (allowed) {
    headers["Access-Control-Allow-Origin"] = allowed;
  }
  headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS";
  headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization";
  headers["Access-Control-Max-Age"] = "86400";
  return headers;
}

async function importSigningKeyFromPassword(password) {
  const material = new TextEncoder().encode(`${password}|${SIGNING_INFO}`);
  const digest = await crypto.subtle.digest("SHA-256", material);
  return crypto.subtle.importKey(
    "raw",
    digest,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

function bytesToB64url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  const b64 = btoa(bin);
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function b64urlToBytes(s) {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function createSessionToken(env) {
  const exp = Date.now() + SESSION_TTL_MS;
  const payload = JSON.stringify({ exp });
  const key = await importSigningKeyFromPassword(env.CHAT_PASSWORD);
  const sig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload)),
  );
  return `${bytesToB64url(new TextEncoder().encode(payload))}.${bytesToB64url(sig)}`;
}

async function verifySessionToken(token, env) {
  if (!token || typeof token !== "string") return null;
  const dot = token.indexOf(".");
  if (dot < 1) return null;
  const payloadB64 = token.slice(0, dot);
  const sigB64 = token.slice(dot + 1);
  let payloadBytes;
  let sigBytes;
  try {
    payloadBytes = b64urlToBytes(payloadB64);
    sigBytes = b64urlToBytes(sigB64);
  } catch {
    return null;
  }
  const payload = new TextDecoder().decode(payloadBytes);
  let parsed;
  try {
    parsed = JSON.parse(payload);
  } catch {
    return null;
  }
  if (typeof parsed.exp !== "number" || parsed.exp < Date.now()) return null;
  const key = await importSigningKeyFromPassword(env.CHAT_PASSWORD);
  const ok = await crypto.subtle.verify("HMAC", key, sigBytes, payloadBytes);
  return ok ? parsed : null;
}

function getBearerToken(request) {
  const h = request.headers.get("Authorization") || "";
  const m = /^Bearer\s+(.+)$/i.exec(h.trim());
  return m ? m[1].trim() : null;
}

async function readMessages(env) {
  const raw = await env.CHAT_KV.get(MESSAGES_KEY, "text");
  if (!raw) return [];
  try {
    const arr = JSON.parse(raw);
    return Array.isArray(arr) ? arr : [];
  } catch {
    return [];
  }
}

async function writeMessages(env, messages) {
  const trimmed = messages.slice(-MAX_MESSAGES);
  await env.CHAT_KV.put(MESSAGES_KEY, JSON.stringify(trimmed));
  return trimmed;
}

export default {
  async fetch(request, env) {
    const cors = getCorsHeaders(request, env);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    try {
      if (path === "/login" && request.method === "POST") {
        if (!env.CHAT_PASSWORD) {
          return jsonResponse({ error: "Server misconfigured" }, 500, cors);
        }
        let body;
        try {
          body = await request.json();
        } catch {
          return jsonResponse({ error: "Invalid JSON" }, 400, cors);
        }
        const password = body && typeof body.password === "string" ? body.password : "";
        if (password !== env.CHAT_PASSWORD) {
          return jsonResponse({ error: "Unauthorized" }, 401, cors);
        }
        const token = await createSessionToken(env);
        return jsonResponse({ token }, 200, cors);
      }

      if (path === "/messages" && request.method === "GET") {
        const session = await verifySessionToken(getBearerToken(request), env);
        if (!session) {
          return jsonResponse({ error: "Unauthorized" }, 401, cors);
        }
        const messages = await readMessages(env);
        return jsonResponse({ messages }, 200, cors);
      }

      if (path === "/messages" && request.method === "POST") {
        const session = await verifySessionToken(getBearerToken(request), env);
        if (!session) {
          return jsonResponse({ error: "Unauthorized" }, 401, cors);
        }
        let body;
        try {
          body = await request.json();
        } catch {
          return jsonResponse({ error: "Invalid JSON" }, 400, cors);
        }
        const text = body && typeof body.text === "string" ? body.text.trim() : "";
        if (!text) {
          return jsonResponse({ error: "text required" }, 400, cors);
        }
        if (text.length > 2000) {
          return jsonResponse({ error: "text too long" }, 400, cors);
        }
        const from =
          body && typeof body.from === "string" && body.from.trim()
            ? body.from.trim().slice(0, 64)
            : "anon";
        const messages = await readMessages(env);
        const msg = {
          id: crypto.randomUUID(),
          text,
          from,
          ts: Date.now(),
        };
        messages.push(msg);
        const saved = await writeMessages(env, messages);
        return jsonResponse({ ok: true, message: msg, messages: saved }, 201, cors);
      }

      return jsonResponse({ error: "Not found" }, 404, cors);
    } catch (e) {
      return jsonResponse({ error: "Internal error" }, 500, cors);
    }
  },
};
