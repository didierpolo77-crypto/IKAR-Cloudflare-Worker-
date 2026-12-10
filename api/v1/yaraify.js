import { verifyFirebaseBearer, allowChatRequest } from "../../lib/firebase-auth.js";
import { normalizeYaraifyLookup } from "../../lib/yaraify.js";

const YARAIFY_URL = "https://yaraify-api.abuse.ch/api/v1/";
const MAX_RESPONSE_BYTES = 1024 * 1024;

function send(res, status, data) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store, max-age=0");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Vary", "Authorization");
  res.end(JSON.stringify(data));
}

function parseBody(body) {
  if (typeof body === "string") {
    try { return JSON.parse(body); } catch { return null; }
  }
  return body;
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return send(res, 405, { error: "method_not_allowed" });
  }

  const firebaseUser = await verifyFirebaseBearer(req.headers.authorization);
  if (!firebaseUser) return send(res, 401, { error: "invalid_firebase_token" });
  if (!allowChatRequest(firebaseUser.uid)) return send(res, 429, { error: "rate_limited" });

  const body = parseBody(req.body);
  const sha256 = typeof body?.sha256 === "string" ? body.sha256.trim().toLowerCase() : "";
  if (!/^[a-f0-9]{64}$/.test(sha256)) return send(res, 400, { error: "invalid_sha256" });

  const authKey = (process.env.ABUSECH_AUTH_KEY || process.env.URLHAUS_AUTH_KEY || "").trim();
  if (!authKey) return send(res, 503, { error: "yaraify_auth_key_not_configured" });

  let upstream;
  try {
    upstream = await fetch(YARAIFY_URL, {
      method: "POST",
      headers: {
        "Auth-Key": authKey,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ query: "lookup_hash", search_term: sha256 }),
      signal: AbortSignal.timeout(12_000),
    });
  } catch {
    return send(res, 502, { error: "yaraify_unreachable" });
  }

  if (!upstream.ok) return send(res, upstream.status === 429 ? 429 : 502, {
    error: upstream.status === 403 ? "yaraify_auth_rejected" : "yaraify_upstream_failed",
    upstream_status: upstream.status,
  });

  let raw;
  try { raw = await upstream.text(); }
  catch { return send(res, 502, { error: "yaraify_invalid_response" }); }
  if (Buffer.byteLength(raw, "utf8") > MAX_RESPONSE_BYTES) return send(res, 502, { error: "yaraify_response_too_large" });

  let data;
  try { data = JSON.parse(raw); }
  catch { return send(res, 502, { error: "yaraify_invalid_json" }); }

  if (data?.query_status === "no_result") {
    return send(res, 200, {
      source: "yaraify", query_status: "no_result", found: false, sha256,
      note: "Aucun résultat YARAify pour cette empreinte. Cela ne prouve pas que le fichier est sain.",
    });
  }

  const result = normalizeYaraifyLookup(data, sha256);
  if (!result) return send(res, 502, { error: "yaraify_unexpected_response" });
  return send(res, 200, result);
}

export const config = { maxDuration: 20 };
