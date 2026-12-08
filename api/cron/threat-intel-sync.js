import { timingSafeEqual } from "node:crypto";

const BASE44_INGEST_URL = (process.env.BASE44_THREAT_INTEL_INGEST_URL || "").trim();
const BASE44_TOKEN = (process.env.BASE44_INGEST_TOKEN || "").trim();
const ABUSECH_KEY = (process.env.ABUSECH_AUTH_KEY || process.env.URLHAUS_AUTH_KEY || "").trim();
const MAX_BATCH = 500;
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
const FEEDS = {
  malwarebazaar: { key: "malwarebazaar-community", url: "https://mb-api.abuse.ch/api/v1/" },
  urlhaus: { key: "urlhaus-community", url: "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/" },
  threatfox: { key: "threatfox-community", url: "https://threatfox-api.abuse.ch/api/v1/" },
  yara_forge: { key: "yara-forge-full", url: "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest" },
};

function send(res, status, body) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store, max-age=0");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.end(JSON.stringify(body));
}

function authorized(req) {
  const expected = process.env.CRON_SECRET || "";
  const supplied = req.headers.authorization || "";
  if (!expected || !supplied.startsWith("Bearer ")) return false;
  const a = Buffer.from(supplied.slice(7));
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

function safeDate(value) {
  if (!value || typeof value !== "string") return undefined;
  const parsed = new Date(value.replace(" UTC", "Z").replace(" ", "T"));
  return Number.isNaN(parsed.getTime()) ? undefined : parsed.toISOString();
}

function clean(value, max = 500) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

async function fetchJson(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    signal: AbortSignal.timeout(18_000),
    headers: {
      "User-Agent": "IKAR-Threat-Intelligence/1.0",
      Accept: "application/json",
      ...(options.headers || {}),
    },
  });
  if (!response.ok) throw new Error(`provider_http_${response.status}`);
  const raw = await response.text();
  if (Buffer.byteLength(raw, "utf8") > MAX_RESPONSE_BYTES) throw new Error("provider_response_too_large");
  try { return JSON.parse(raw); } catch { throw new Error("provider_invalid_json"); }
}

function base44Target() {
  if (!BASE44_INGEST_URL || !BASE44_TOKEN) throw new Error("base44_ingest_not_configured");
  const target = new URL(BASE44_INGEST_URL);
  if (target.protocol !== "https:" || !target.hostname.endsWith(".base44.app") || target.pathname !== "/api/threat-intel-ingest") {
    throw new Error("base44_ingest_url_invalid");
  }
  return target.toString();
}

async function postBase44(payload) {
  const response = await fetch(base44Target(), {
    method: "POST",
    headers: {
      Authorization: `Bearer ${BASE44_TOKEN}`,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(18_000),
  });
  if (!response.ok) throw new Error(`base44_ingest_http_${response.status}`);
  const result = await response.json();
  if (result?.ok !== true) throw new Error("base44_ingest_rejected");
  return result;
}

async function recordFeedError(source, error) {
  try {
    await postBase44({
      source,
      feed_key: FEEDS[source].key,
      error: clean(error?.message || "provider_sync_failed", 300),
    });
  } catch {
    // Do not leak provider credentials or request bodies into logs.
  }
}

async function sendBatches(source, items, field, version = "") {
  let added = 0;
  const batches = [];
  for (let i = 0; i < items.length; i += MAX_BATCH) batches.push(items.slice(i, i + MAX_BATCH));
  if (!batches.length) batches.push([]);
  for (const batch of batches) {
    const result = await postBase44({
      source,
      feed_key: FEEDS[source].key,
      version,
      [field]: batch,
    });
    added += Number(result.hashes_added || 0) + Number(result.indicators_added || 0) + Number(result.yara_rules_added || 0);
  }
  if (batches.length > 1) {
    await postBase44({
      source,
      feed_key: FEEDS[source].key,
      version,
      summary_only: true,
      total_records_seen: items.length,
      total_records_added: added,
    });
  }
  return { received: items.length, added };
}

async function syncMalwareBazaar() {
  if (!ABUSECH_KEY) throw new Error("abusech_auth_key_missing");
  const form = new URLSearchParams({ query: "recent_detections", hours: "48" });
  const data = await fetchJson(FEEDS.malwarebazaar.url, {
    method: "POST",
    headers: { "Auth-Key": ABUSECH_KEY, "Content-Type": "application/x-www-form-urlencoded" },
    body: form,
  });
  if (!["ok", "no_results"].includes(data.query_status)) throw new Error(`malwarebazaar_${clean(data.query_status, 80) || "invalid_status"}`);
  const hashes = (Array.isArray(data.data) ? data.data : []).map((item) => ({
    sha256: clean(item.sha256_hash, 64).toLowerCase(),
    sha1: clean(item.sha1_hash, 40),
    md5: clean(item.md5_hash, 32),
    malware_family: clean(item.signature, 120),
    malware_name: clean(item.signature, 160),
    file_name: clean(item.file_name, 255),
    file_type: clean(item.file_type, 80),
    file_size: Number.isSafeInteger(Number(item.file_size)) ? Number(item.file_size) : undefined,
    source_reference: item.sha256_hash ? `https://bazaar.abuse.ch/sample/${encodeURIComponent(item.sha256_hash)}/` : "",
    first_seen: safeDate(item.first_seen),
    last_seen: safeDate(item.last_seen),
    tags: Array.isArray(item.tags) ? item.tags : (typeof item.tags === "string" ? item.tags.split(",").map((tag) => tag.trim()) : []),
    severity: "high",
  })).filter((item) => /^[a-f0-9]{64}$/.test(item.sha256));
  const result = await sendBatches("malwarebazaar", hashes, "hashes", "recent_detections_48h");
  return { status: "success", ...result };
}

async function syncUrlhaus() {
  if (!ABUSECH_KEY) throw new Error("abusech_auth_key_missing");
  const data = await fetchJson(FEEDS.urlhaus.url, { headers: { "Auth-Key": ABUSECH_KEY } });
  if (!["ok", "no_results"].includes(data.query_status)) throw new Error(`urlhaus_${clean(data.query_status, 80) || "invalid_status"}`);
  const indicators = [];
  for (const item of (Array.isArray(data.urls) ? data.urls : [])) {
    const url = clean(item.url, 2048);
    const host = clean(item.host, 253).toLowerCase();
    const online = item.url_status === "online";
    const details = [
      `URLhaus ID: ${clean(item.id, 40)}`,
      `status: ${clean(item.url_status, 20) || "unknown"}`,
      `threat: ${clean(item.threat, 80)}`,
      item.urlhaus_reference ? `reference: ${clean(item.urlhaus_reference, 300)}` : "",
    ].filter(Boolean).join("; ");
    if (url) indicators.push({
      value: url, indicator_type: "url", severity: online ? "high" : "medium",
      status: online ? "active" : "monitoring", description: details,
      tags: Array.isArray(item.tags) ? item.tags : [], first_seen: safeDate(item.date_added),
      last_seen: safeDate(item.date_added),
    });
    if (host && host.includes(".") && !/^[0-9.]+$/.test(host)) indicators.push({
      value: host, indicator_type: "domain", severity: online ? "high" : "medium",
      status: online ? "active" : "monitoring", description: `URLhaus host; ${details}`,
      tags: Array.isArray(item.tags) ? item.tags : [], first_seen: safeDate(item.date_added),
      last_seen: safeDate(item.date_added),
    });
  }
  const result = await sendBatches("urlhaus", indicators, "indicators", "recent_3_days");
  return { status: "success", ...result };
}

function threatFoxType(value) {
  const type = clean(value, 40).toLowerCase();
  if (["domain", "fqdn"].includes(type)) return "domain";
  if (["ip", "ip:port"].includes(type)) return "ip";
  if (type === "url") return "url";
  if (["md5", "sha1", "sha256", "hash"].includes(type)) return "hash";
  if (type === "email") return "email";
  return null;
}

async function syncThreatFox() {
  if (!ABUSECH_KEY) throw new Error("abusech_auth_key_missing");
  const data = await fetchJson(FEEDS.threatfox.url, {
    method: "POST",
    headers: { "Auth-Key": ABUSECH_KEY, "Content-Type": "application/json" },
    body: JSON.stringify({ query: "get_iocs", days: 1 }),
  });
  if (!["ok", "no_result"].includes(data.query_status)) throw new Error(`threatfox_${clean(data.query_status, 80) || "invalid_status"}`);
  const indicators = (Array.isArray(data.data) ? data.data : []).map((item) => {
    const type = threatFoxType(item.ioc_type);
    if (!type) return null;
    const confidence = Number(item.confidence_level);
    const tags = Array.isArray(item.tags) ? item.tags : [];
    return {
      value: clean(item.ioc, 2048),
      indicator_type: type,
      confidence: Number.isFinite(confidence) ? confidence : undefined,
      severity: Number.isFinite(confidence) && confidence >= 70 ? "high" : "medium",
      status: "active",
      description: [
        clean(item.threat_type, 120),
        clean(item.malware_printable, 160) || clean(item.malware, 160),
        clean(item.reference, 300),
      ].filter(Boolean).join("; "),
      tags,
      first_seen: safeDate(item.first_seen_utc),
      last_seen: safeDate(item.last_seen_utc),
    };
  }).filter((item) => item?.value);
  const result = await sendBatches("threatfox", indicators, "indicators", "last_24_hours");
  return { status: "success", ...result };
}

async function syncYaraForge() {
  const data = await fetchJson(FEEDS.yara_forge.url, {
    headers: { "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" },
  });
  const version = clean(data.tag_name, 80);
  if (!version) throw new Error("yara_forge_release_tag_missing");
  const assets = Array.isArray(data.assets) ? data.assets : [];
  const fullAsset = assets.find((asset) => /full/i.test(clean(asset.name, 200)));
  const metadata = {
    source: "yara_forge",
    feed_key: FEEDS.yara_forge.key,
    version,
    hashes: [],
    indicators: [],
    yara_rules: [],
  };
  await postBase44(metadata);
  return {
    status: "metadata_only",
    version,
    published_at: clean(data.published_at, 40),
    full_package_asset: fullAsset ? clean(fullAsset.name, 200) : null,
    full_package_url: fullAsset ? clean(fullAsset.browser_download_url, 1000) : null,
    rules_imported: 0,
    note: "Release metadata only; the Full archive must still be downloaded, checksum-verified and compiled with the Android YARA engine before rules can be enabled.",
  };
}

export default async function handler(req, res) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return send(res, 405, { error: "method_not_allowed" });
  }
  if (!authorized(req)) return send(res, 401, { error: "unauthorized" });

  if (!BASE44_INGEST_URL || !BASE44_TOKEN) {
    return send(res, 503, { error: "base44_ingest_not_configured" });
  }

  const results = {};
  const tasks = [
    ["malwarebazaar", syncMalwareBazaar],
    ["urlhaus", syncUrlhaus],
    ["threatfox", syncThreatFox],
    ["yara_forge", syncYaraForge],
  ];
  await Promise.all(tasks.map(async ([source, run]) => {
    try {
      results[source] = await run();
    } catch (error) {
      await recordFeedError(source, error);
      results[source] = { status: "failed", error: clean(error?.message || "sync_failed", 180) };
    }
  }));

  const failures = Object.values(results).filter((item) => item.status === "failed").length;
  return send(res, failures === tasks.length ? 502 : 200, {
    ok: failures === 0,
    partial_success: failures > 0 && failures < tasks.length,
    scheduled_at: new Date().toISOString(),
    results,
    note: "No malware samples are downloaded. YARA Forge is metadata-only until a separate archive validation pipeline is completed.",
  });
}

export const config = { maxDuration: 60 };
