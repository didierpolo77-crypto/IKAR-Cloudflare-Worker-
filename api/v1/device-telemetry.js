import { verifyFirebaseBearer, allowChatRequest } from "../../lib/firebase-auth.js";
import { normalizeDeviceTelemetry } from "../../lib/device-telemetry.js";

const BASE44_DEFAULT_URL = "https://ikar-assistant-supervision-40364131.base44.app/api/device-telemetry";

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

function base44Url() {
  const raw = (process.env.BASE44_INGEST_URL || BASE44_DEFAULT_URL).trim();
  try {
    const url = new URL(raw);
    if (url.protocol !== "https:" || !url.hostname.endsWith(".base44.app") || url.pathname !== "/api/device-telemetry") {
      return null;
    }
    return url.toString();
  } catch {
    return null;
  }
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
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return send(res, 400, { error: "invalid_json" });
  }
  let size = 0;
  try { size = Buffer.byteLength(JSON.stringify(body), "utf8"); } catch { return send(res, 400, { error: "invalid_json" }); }
  if (size > 64 * 1024) return send(res, 413, { error: "payload_too_large" });

  const payload = normalizeDeviceTelemetry(body, firebaseUser.uid);
  if (!payload) return send(res, 400, { error: "invalid_payload" });

  const ingestToken = (process.env.BASE44_INGEST_TOKEN || "").trim();
  if (!ingestToken) return send(res, 503, { error: "base44_ingest_not_configured" });
  const target = base44Url();
  if (!target) return send(res, 503, { error: "base44_ingest_url_invalid" });

  let upstream;
  try {
    upstream = await fetch(target, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${ingestToken}`,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    return send(res, 502, { error: "base44_unreachable" });
  }

  if (!upstream.ok) {
    return send(res, 502, {
      error: "base44_ingest_failed",
      upstream_status: upstream.status,
    });
  }

  let result;
  try { result = await upstream.json(); }
  catch { return send(res, 502, { error: "invalid_base44_response" }); }

  if (result?.ok !== true) return send(res, 502, { error: "base44_rejected_telemetry" });
  return send(res, 200, {
    ok: true,
    device_id: payload.device.device_id,
    events_received: payload.events.length,
    events_created: Number.isSafeInteger(result.events_created) ? result.events_created : 0,
    received_at: result.received_at || new Date().toISOString(),
  });
}
