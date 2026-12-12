import { isIP } from "node:net";

const FEED_BASE = "https://www.circl.lu/doc/misp/feed-osint";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function clean(value, max = 500) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function isHash(value, length) {
  return new RegExp("^[a-f0-9]{" + length + "}$", "i").test(value);
}

function validDomain(value) {
  const host = clean(value, 253).toLowerCase().replace(/\.$/, "");
  if (!host || isIP(host) !== 0 || !host.includes(".")) return false;
  return host.split(".").every((label) =>
    label.length > 0 && label.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
  );
}

function validUrl(value) {
  try {
    const parsed = new URL(value);
    return ["http:", "https:"].includes(parsed.protocol);
  } catch {
    return false;
  }
}

function tagNames(values) {
  const tags = Array.isArray(values) ? values : [];
  return [...new Set(tags.map((tag) =>
    clean(typeof tag === "string" ? tag : tag?.name, 80)
  ).filter(Boolean))].slice(0, 40);
}

export function selectRecentCirclEvents(manifest, now = Date.now(), lookbackHours = 72, limit = 40) {
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    throw new Error("circl_invalid_manifest");
  }
  const cutoff = Math.floor(now / 1000) - lookbackHours * 3600;
  return Object.entries(manifest)
    .filter(([uuid, entry]) => UUID.test(uuid) && entry && typeof entry === "object")
    .map(([uuid, entry]) => ({ uuid, timestamp: Number(entry.timestamp) }))
    .filter((entry) => Number.isFinite(entry.timestamp) && entry.timestamp >= cutoff)
    .sort((a, b) => b.timestamp - a.timestamp)
    .slice(0, limit);
}

export function normalizeCirclEvent(payload, uuid) {
  if (!UUID.test(clean(uuid, 64))) throw new Error("circl_invalid_event_id");
  const event = payload?.Event || payload?.event;
  if (!event || typeof event !== "object") throw new Error("circl_invalid_event");
  const attrs = [
    ...(Array.isArray(event.Attribute) ? event.Attribute : []),
    ...(Array.isArray(event.Object) ? event.Object.flatMap((object) => Array.isArray(object?.Attribute) ? object.Attribute : []) : []),
  ];
  const eventTags = tagNames(event.Tag);
  const sourceReference = FEED_BASE + "/" + uuid + ".json";
  const indicators = [];
  for (const attr of attrs) {
    if (!(attr?.to_ids === true || attr?.to_ids === 1 || attr?.to_ids === "1")) continue;
    const rawType = clean(attr.type, 80).toLowerCase();
    const value = clean(attr.value, 2048);
    if (!value || value.includes("|")) continue;
    let indicatorType;
    if (rawType === "sha256" && isHash(value, 64)) indicatorType = "hash";
    else if (rawType === "sha1" && isHash(value, 40)) indicatorType = "hash";
    else if (rawType === "md5" && isHash(value, 32)) indicatorType = "hash";
    else if (["ip-src", "ip-dst"].includes(rawType) && isIP(value)) indicatorType = "ip";
    else if (["domain", "hostname"].includes(rawType) && validDomain(value)) indicatorType = "domain";
    else if (rawType === "url" && validUrl(value)) indicatorType = "url";
    else continue;

    const tags = [...new Set(["circl", "misp-osint", ...eventTags, ...tagNames(attr.Tag)])].slice(0, 40);
    indicators.push({
      value: indicatorType === "domain" ? value.toLowerCase().replace(/\.$/, "") : value,
      indicator_type: indicatorType,
      severity: "medium",
      status: "active",
      description: clean(event.info, 240) || "CIRCL MISP OSINT indicator",
      tags,
      source_reference: sourceReference,
    });
  }
  return [...new Map(indicators.map((item) => [item.indicator_type + ":" + item.value, item])).values()];
}
