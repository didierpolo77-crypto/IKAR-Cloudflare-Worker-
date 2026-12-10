import { isIP } from "node:net";

function clean(value, max = 500) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function safeDate(value) {
  if (typeof value !== "string" || !value.trim()) return undefined;
  const parsed = new Date(value.trim().replace(/ UTC$/i, "Z").replace(" ", "T"));
  return Number.isNaN(parsed.getTime()) ? undefined : parsed.toISOString();
}

function cleanTags(value) {
  const values = Array.isArray(value) ? value : typeof value === "string" ? value.split(",") : [];
  return [...new Set(values.map((tag) => clean(tag, 80)).filter(Boolean))].slice(0, 50);
}

function validHash(value, length) {
  if (typeof value !== "string") return undefined;
  const hash = value.trim().toLowerCase();
  return new RegExp(`^[a-f0-9]{${length}}import { isIP } from "node:net";

function clean(value, max = 500) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function safeDate(value) {
  if (typeof value !== "string" || !value.trim()) return undefined;
  const parsed = new Date(value.trim().replace(/ UTC$/i, "Z").replace(" ", "T"));
  return Number.isNaN(parsed.getTime()) ? undefined : parsed.toISOString();
}

function cleanTags(value) {
  const values = Array.isArray(value) ? value : typeof value === "string" ? value.split(",") : [];
  return [...new Set(values.map((tag) => clean(tag, 80)).filter(Boolean))].slice(0, 50);
}

).test(hash) ? hash : undefined;
}

function assertStatus(response, accepted, provider) {
  if (!response || typeof response !== "object" || !accepted.includes(response.query_status)) {
    throw new Error(`${provider}_invalid_response`);
  }
}

/** Normalize MalwareBazaar metadata only; never fetch or store malware binaries. */
export function normalizeMalwareBazaar(response) {
  assertStatus(response, ["ok", "no_results"], "malwarebazaar");
  return (Array.isArray(response.data) ? response.data : []).map((item) => {
    const sha256 = validHash(item?.sha256_hash, 64);
    if (!sha256) return null;
    const sha1 = validHash(item?.sha1_hash, 40);
    const md5 = validHash(item?.md5_hash, 32);
    const size = Number(item?.file_size);
    const record = {
      sha256,
      malware_family: clean(item?.signature, 120) || undefined,
      malware_name: clean(item?.signature, 160) || undefined,
      file_name: clean(item?.file_name, 255) || undefined,
      file_type: clean(item?.file_type, 80) || undefined,
      source_reference: `https://bazaar.abuse.ch/sample/${sha256}/`,
      first_seen: safeDate(item?.first_seen),
      tags: cleanTags(item?.tags),
      severity: "high",
    };
    if (sha1) record.sha1 = sha1;
    if (md5) record.md5 = md5;
    if (Number.isSafeInteger(size) && size >= 0) record.file_size = size;
    const lastSeen = safeDate(item?.last_seen);
    if (lastSeen) record.last_seen = lastSeen;
    return record;
  }).filter(Boolean);
}

function isDomain(host) {
  const value = clean(host, 253).toLowerCase().replace(/\.$/, "");
  if (!value || isIP(value) !== 0 || !value.includes(".")) return false;
  return value.split(".").every((label) =>
    label.length > 0 && label.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
  );
}

/** Normalize URLhaus URLs and hostnames; historical/offline URLs are not marked active. */
export function normalizeUrlhaus(response) {
  assertStatus(response, ["ok", "no_results"], "urlhaus");
  const indicators = [];
  for (const item of (Array.isArray(response.urls) ? response.urls : [])) {
    const url = clean(item?.url, 2048);
    const host = clean(item?.host, 253).toLowerCase();
    const online = item?.url_status === "online";
    const status = online ? "active" : item?.url_status === "offline" ? "monitoring" : "unknown";
    const details = [
      `URLhaus ID: ${clean(item?.id, 40)}`,
      `status: ${clean(item?.url_status, 20) || "unknown"}`,
      `threat: ${clean(item?.threat, 80)}`,
      item?.urlhaus_reference ? `reference: ${clean(item.urlhaus_reference, 300)}` : "",
    ].filter(Boolean).join("; ");
    const common = {
      severity: online ? "high" : "medium",
      status,
      description: details,
      tags: cleanTags(item?.tags),
      first_seen: safeDate(item?.date_added),
    };
    if (url) indicators.push({ value: url, indicator_type: "url", ...common });
    if (isDomain(host)) indicators.push({
      value: host,
      indicator_type: "domain",
      ...common,
      description: `URLhaus host; ${details}`,
    });
  }
  return indicators;
}

function threatFoxType(value) {
  const type = clean(value, 40).toLowerCase();
  if (["domain", "fqdn"].includes(type)) return "domain";
  if (["ip", "ip:port", "ipv4:port", "ipv6:port"].includes(type)) return "ip";
  if (type === "url") return "url";
  if (["md5", "sha1", "sha256", "hash", "md5_hash", "sha1_hash", "sha256_hash"].includes(type)) return "hash";
  if (type === "email") return "email";
  return null;
}

/** Preserve provider confidence verbatim when valid; never manufacture a confidence score. */
export function normalizeThreatFox(response) {
  assertStatus(response, ["ok", "no_result", "no_results"], "threatfox");
  return (Array.isArray(response.data) ? response.data : []).map((item) => {
    const type = threatFoxType(item?.ioc_type);
    const value = clean(item?.ioc, 2048);
    if (!type || !value) return null;
    const rawConfidence = item?.confidence_level;
    const confidenceMissing = rawConfidence == null ||
      (typeof rawConfidence === "string" && rawConfidence.trim() === "");
    const confidence = confidenceMissing ? NaN : Number(rawConfidence);
    const hasConfidence = Number.isInteger(confidence) && confidence >= 0 && confidence <= 100;
    const description = [
      clean(item?.threat_type, 120),
      clean(item?.malware_printable, 160) || clean(item?.malware, 160),
      clean(item?.reference, 300),
    ].filter(Boolean).join("; ");
    const record = {
      value,
      indicator_type: type,
      severity: hasConfidence && confidence >= 70 ? "high" : "medium",
      status: "active",
      description,
      tags: cleanTags(item?.tags),
      first_seen: safeDate(item?.first_seen_utc),
      last_seen: safeDate(item?.last_seen_utc),
    };
    if (hasConfidence) record.confidence = confidence;
    return record;
  }).filter(Boolean);
}
