import { timingSafeEqual } from "node:crypto";
import { normalizeCertFrHashes } from "../../lib/certfr-feed.js";
import { normalizeCirclEvent, selectRecentCirclEvents } from "../../lib/circl-feed.js";
import { normalizeOffseqFeed, OFFSEQ_FEED_URLS } from "../../lib/offseq-feed.js";
import { normalizeCisaKev } from "../../lib/cisa-kev.js";
import { normalizeTweetFeedHashes, TWEETFEED_HASH_URLS } from "../../lib/tweetfeed-hashes.js";
import { normalizeAprensecHashes, APRENSEC_HASH_URL } from "../../lib/aprensec-feed.js";

const BASE44_INGEST_URL = (process.env.BASE44_THREAT_INTEL_INGEST_URL || "").trim();
const BASE44_TOKEN = (process.env.BASE44_INGEST_TOKEN || "").trim();
const MAX_BATCH = 500;
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
const FEEDS = {
  yara_forge: { key: "yara-forge-full", url: "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest" },
  certfr: { key: "certfr-misp-hashes", url: "https://misp.cert.ssi.gouv.fr/feed-misp/hashes.csv" },
  circl: { key: "circl-osint-misp", url: "https://www.circl.lu/doc/misp/feed-osint/" },
  offseq: { key: "offseq-mirage-community", url: "https://feeds.offseq.com/" },
  cisa_kev: { key: "cisa-known-exploited-vulnerabilities", url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" },
  tweetfeed: { key: "tweetfeed-community-hashes", url: "https://api.tweetfeed.live/v1/week" },
  aprensec: { key: "aprensec-corroborated-malware-hashes", url: APRENSEC_HASH_URL },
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

function clean(value, max = 500) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

async function fetchJson(url, options = {}, maxBytes = MAX_RESPONSE_BYTES) {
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
  if (Buffer.byteLength(raw, "utf8") > maxBytes) throw new Error("provider_response_too_large");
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

async function fetchText(url) {
  const response = await fetch(url, {
    signal: AbortSignal.timeout(18_000),
    headers: { "User-Agent": "IKAR-Threat-Intelligence/1.0", Accept: "text/csv,text/plain;q=0.9,*/*;q=0.1" },
  });
  if (!response.ok) throw new Error(`provider_http_${response.status}`);
  const raw = await response.text();
  if (Buffer.byteLength(raw, "utf8") > MAX_RESPONSE_BYTES) throw new Error("provider_response_too_large");
  if (/^\s*<!doctype html|^\s*<html/i.test(raw)) throw new Error("provider_invalid_csv");
  return { text: raw, lastModified: response.headers.get("last-modified") || "" };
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

async function syncCertFr() {
  const feed = await fetchText(FEEDS.certfr.url);
  const indicators = normalizeCertFrHashes(feed.text);
  const version = clean(feed.lastModified, 80) || "current";
  const result = await sendBatches("certfr", indicators, "indicators", version);
  return { status: "success", ...result, last_modified: feed.lastModified || null };
}

async function syncCircl() {
  const manifestUrl = FEEDS.circl.url + "manifest.json";
  const manifest = await fetchJson(manifestUrl, {}, 2 * 1024 * 1024);
  const events = selectRecentCirclEvents(manifest, Date.now(), 72, 40);
  const indicators = [];
  let fetchedEvents = 0;
  for (let i = 0; i < events.length; i += 4) {
    const group = events.slice(i, i + 4);
    const payloads = await Promise.all(group.map(async (event) => {
      const payload = await fetchJson(FEEDS.circl.url + encodeURIComponent(event.uuid) + ".json", {}, 2 * 1024 * 1024);
      return { event, payload };
    }));
    for (const { event, payload } of payloads) {
      indicators.push(...normalizeCirclEvent(payload, event.uuid));
      fetchedEvents += 1;
    }
  }
  const deduped = [...new Map(indicators.map((item) => [item.indicator_type + ":" + item.value, item])).values()];
  const version = events[0]?.timestamp ? String(events[0].timestamp) : "no-recent-events";
  const result = await sendBatches("circl", deduped, "indicators", version);
  return { status: "success", ...result, events_fetched: fetchedEvents, manifest_events_selected: events.length };
}

async function syncOffseq() {
  const [ipv4, urls, hashes, cves] = await Promise.all([
    fetchText(OFFSEQ_FEED_URLS.ipv4),
    fetchText(OFFSEQ_FEED_URLS.urls),
    fetchText(OFFSEQ_FEED_URLS.hashes),
    fetchText(OFFSEQ_FEED_URLS.cves),
  ]);
  const indicators = normalizeOffseqFeed({
    ipv4: ipv4.text,
    urls: urls.text,
    hashes: hashes.text,
    cves: cves.text,
  });
  const latestModified = [ipv4.lastModified, urls.lastModified, hashes.lastModified, cves.lastModified]
    .filter(Boolean).sort().at(-1) || "daily-snapshot";
  const result = await sendBatches("offseq", indicators, "indicators", latestModified);
  return {
    status: "success",
    ...result,
    feeds_checked: 4,
    hashes_received: indicators.filter((item) => item.indicator_type === "hash").length,
    note: "Indicators remain monitoring/pending and non-distributable until independently validated. The SHA-256 feed can legitimately be empty.",
  };
}

async function syncCisaKev() {
  const catalog = await fetchJson(FEEDS.cisa_kev.url, {}, 8 * 1024 * 1024);
  const indicators = normalizeCisaKev(catalog);
  const version = clean(catalog.catalogVersion, 40);
  if (!version) throw new Error("cisa_kev_catalog_version_missing");
  const result = await sendBatches("cisa_kev", indicators, "indicators", version);
  return {
    status: "success",
    ...result,
    catalog_version: version,
    catalog_date: clean(catalog.dateReleased, 40),
    declared_count: Number(catalog.count),
  };
}

async function syncTweetFeed() {
  const [md5, sha256] = await Promise.all([
    fetchJson(TWEETFEED_HASH_URLS.md5, {}, 4 * 1024 * 1024),
    fetchJson(TWEETFEED_HASH_URLS.sha256, {}, 4 * 1024 * 1024),
  ]);
  const indicators = normalizeTweetFeedHashes({ md5, sha256 });
  const result = await sendBatches("tweetfeed", indicators, "indicators", "rolling-7-day");
  return {
    status: "success",
    ...result,
    md5_received: indicators.filter((item) => item.tags.includes("md5")).length,
    sha256_received: indicators.filter((item) => item.tags.includes("sha256")).length,
    window: "7 days; daily overlap catches late community reports",
    note: "CC0 community-reported hashes; independent validation is required and indicators remain monitoring-only.",
  };
}

async function syncAprensec() {
  const feed = await fetchText(APRENSEC_HASH_URL);
  const parsed = normalizeAprensecHashes(feed.text);
  const version = parsed.latest_listed || clean(feed.lastModified, 80) || "daily-snapshot";
  const result = await sendBatches("aprensec", parsed.indicators, "indicators", version);
  return {
    status: "success",
    ...result,
    source_rows: parsed.rows_accepted,
    sha256_received: parsed.counts.sha256,
    sha1_received: parsed.counts.sha1,
    md5_received: parsed.counts.md5,
    license: "CC0-1.0",
    validation: "Source says every entry is confirmed by two independent sources and checked against known-good files.",
  };
}

async function syncYaraForge() {
  const data = await fetchJson(FEEDS.yara_forge.url, {
    headers: { "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" },
  });
  const version = clean(data.tag_name, 80);
  if (!version) throw new Error("yara_forge_release_tag_missing");
  const assets = Array.isArray(data.assets) ? data.assets : [];
  const fullAsset = assets.find((asset) => /full/i.test(clean(asset.name, 200)));
  await postBase44({
    source: "yara_forge",
    feed_key: FEEDS.yara_forge.key,
    version,
    hashes: [],
    indicators: [],
    yara_rules: [],
  });
  return {
    status: "metadata_only",
    version,
    published_at: clean(data.published_at, 40),
    full_package_asset: fullAsset ? clean(fullAsset.name, 200) : null,
    full_package_url: fullAsset ? clean(fullAsset.browser_download_url, 1000) : null,
    rules_imported: 0,
    note: "Release metadata only; the Full archive still requires download, checksum verification, compilation and Android engine tests.",
  };
}

export default async function handler(req, res) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return send(res, 405, { error: "method_not_allowed" });
  }
  if (!authorized(req)) return send(res, 401, { error: "unauthorized" });
  if (!BASE44_INGEST_URL || !BASE44_TOKEN) return send(res, 503, { error: "base44_ingest_not_configured" });

  const tasks = [
    ["yara_forge", syncYaraForge],
    ["certfr", syncCertFr],
    ["circl", syncCircl],
    ["offseq", syncOffseq],
    ["cisa_kev", syncCisaKev],
    ["tweetfeed", syncTweetFeed],
    ["aprensec", syncAprensec],
  ];
  const results = {};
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
    note: "No malware samples are downloaded. CIRCL indicators are limited to recent MISP events and to_ids attributes. OffSeq indicators are time-windowed, monitoring-only and pending validation. TweetFeed hashes are CC0 community reports, monitoring-only and pending independent validation. Aprensec hashes are CC0 and source-corroborated by two independent sources. YARA Forge remains metadata-only.",
  });
}

export const config = { maxDuration: 60 };
