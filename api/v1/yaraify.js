import { verifyFirebaseBearer, allowChatRequest } from "../../lib/firebase-auth.js";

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

function clean(value, max = 300) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function cleanMatches(value) {
  if (!Array.isArray(value)) return [];
  return value.slice(0, 100).map((match) => ({
    rule_name: clean(match?.rule_name, 160),
    author: clean(match?.author, 160) || null,
    description: clean(match?.description, 500) || null,
    reference: clean(match?.reference, 300) || null,
    tlp: ["WHITE", "GREEN", "AMBER", "RED"].includes(clean(match?.tlp, 10).toUpperCase())
      ? clean(match.tlp, 10).toUpperCase() : null,
  })).filter((match) => match.rule_name);
}

export function normalizeYaraifyLookup(response, requestedHash) {
  if (!response || typeof response !== "object" || response.query_status !== "ok" ||
      !response.data || typeof response.data !== "object" || Array.isArray(response.data)) {
    return null;
  }
  const data = response.data;
  const metadata = data.metadata && typeof data.metadata === "object" ? data.metadata : {};
  const tasks = Array.isArray(data.tasks) ? data.tasks.slice(0, 25) : [];
  const staticMatches = tasks.flatMap((task) => cleanMatches(task?.static_results));
  const unpackedMatches = tasks.flatMap((task) =>
    (Array.isArray(task?.unpack_results) ? task.unpack_results : [])
      .flatMap((item) => cleanMatches(item?.unpacked_yara_matches)));
  const clamav = [...new Set(tasks.flatMap((task) =>
    Array.isArray(task?.clamav_results) ? task.clamav_results.map((x) => clean(x, 180)).filter(Boolean) : []
  ))].slice(0, 100);
  return {
    source: "yaraify",
    query_status: "ok",
    found: true,
    sha256: clean(metadata.sha256_hash, 64).toLowerCase() || requestedHash,
    file_size: Number.isSafeInteger(Number(metadata.file_size)) ? Number(metadata.file_size) : null,
    mime_type: clean(metadata.file_type_mime, 120) || null,
    first_seen: clean(metadata.first_seen, 40) || null,
    last_seen: clean(metadata.last_seen, 40) || null,
    sightings: Number.isSafeInteger(Number(metadata.sightings)) ? Number(metadata.sightings) : null,
    task_count: tasks.length,
    yara_matches: [...new Map([...staticMatches, ...unpackedMatches].map((item) => [item.rule_name, item])).values()].slice(0, 200),
    clamav_matches: clamav,
    note: "Résultat de renseignement distant basé sur le SHA-256. Aucun fichier n'a été envoyé.",
  };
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
