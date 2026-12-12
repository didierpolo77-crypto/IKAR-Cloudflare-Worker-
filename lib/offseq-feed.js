import { isIP } from "node:net";

const BASE = "https://feeds.offseq.com/mirage-feed/latest";
const HASH = /^[a-f0-9]{64}$/i;
const CVE = /^CVE-\d{4}-\d{4,}$/i;

function clean(value, max = 1000) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function validHttpUrl(value) {
  try {
    const parsed = new URL(value);
    return ["http:", "https:"].includes(parsed.protocol);
  } catch {
    return false;
  }
}

function parseCsvLine(line) {
  const fields = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < line.length; i += 1) {
    const char = line[i];
    if (char === '"' && quoted && line[i + 1] === '"') {
      field += '"';
      i += 1;
    } else if (char === '"') {
      quoted = !quoted;
    } else if (char === "," && !quoted) {
      fields.push(field);
      field = "";
    } else {
      field += char;
    }
  }
  fields.push(field);
  return fields;
}

function indicator(value, indicatorType, description, extraTags = []) {
  return {
    value,
    indicator_type: indicatorType,
    severity: "medium",
    status: "monitoring",
    description: clean(description, 240) || "Observed by OffSeq Mirage honeypot intelligence",
    tags: ["offseq-mirage", "tlp-clear", "time-windowed", ...extraTags].join(","),
    source: "OffSeq Mirage",
    source_reference: "https://feeds.offseq.com/",
    validation_status: "pending",
    validation_notes: "Community feed indicator; independent validation required before blocking or distribution.",
    distributable: false,
  };
}

export function normalizeOffseqFeed({ ipv4 = "", urls = "", hashes = "", cves = "" } = {}) {
  const indicators = [];
  for (const raw of String(ipv4).split(/\r?\n/)) {
    const value = clean(raw, 80);
    if (isIP(value) === 4) indicators.push(indicator(value, "ip", "Attacker IP observed by OffSeq Mirage in the last 7 days."));
  }
  for (const raw of String(urls).split(/\r?\n/)) {
    const value = clean(raw, 2048);
    if (validHttpUrl(value)) indicators.push(indicator(value, "url", "Payload or command-and-control URL observed by OffSeq Mirage in the last 7 days."));
  }
  for (const raw of String(hashes).split(/\r?\n/)) {
    const value = clean(raw, 128);
    if (HASH.test(value)) indicators.push(indicator(value.toLowerCase(), "hash", "SHA-256 payload hash observed by OffSeq Mirage in the last 30 days."));
  }
  const lines = String(cves).split(/\r?\n/).filter(Boolean);
  if (lines.length > 1) {
    const header = parseCsvLine(lines[0]).map((name) => name.trim().toLowerCase());
    const cveIndex = header.indexOf("cve");
    const statusIndex = header.indexOf("status");
    const cvssIndex = header.indexOf("cvss");
    const attacksIndex = header.indexOf("honeypot_attacks");
    if (cveIndex >= 0) {
      for (const line of lines.slice(1)) {
        const row = parseCsvLine(line);
        const value = clean(row[cveIndex], 40).toUpperCase();
        if (!CVE.test(value)) continue;
        const state = statusIndex >= 0 ? clean(row[statusIndex], 40) : "observed";
        const cvss = cvssIndex >= 0 ? Number(row[cvssIndex]) : NaN;
        const attacks = attacksIndex >= 0 ? Number(row[attacksIndex]) : NaN;
        const severity = Number.isFinite(cvss) ? (cvss >= 9 ? "critical" : cvss >= 7 ? "high" : cvss >= 4 ? "medium" : "low") : "medium";
        indicators.push({
          ...indicator(value, "cve", "OffSeq Mirage: " + state + "; CVSS " + (Number.isFinite(cvss) ? cvss : "not provided") + "; honeypot observations " + (Number.isFinite(attacks) ? attacks : "not provided") + ".", ["vulnerability"]),
          severity,
        });
      }
    }
  }
  return [...new Map(indicators.map((item) => [item.indicator_type + ":" + item.value, item])).values()];
}

export const OFFSEQ_FEED_URLS = {
  ipv4: BASE + "/ipv4-7d.txt",
  urls: BASE + "/urls-7d.txt",
  hashes: BASE + "/hashes-sha256-30d.txt",
  cves: BASE + "/cves-7d.csv",
};
