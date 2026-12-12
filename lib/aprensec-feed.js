const FEED_URL = "https://www.aprensec.com/feeds/hashes/malware/aprensec-malware.csv";
const HASH_FIELDS = [
  ["sha256", /^[a-f0-9]{64}$/i],
  ["sha1", /^[a-f0-9]{40}$/i],
  ["md5", /^[a-f0-9]{32}$/i],
];

function clean(value, max = 300) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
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

function safeDate(value) {
  const raw = clean(value, 20);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(raw)) return undefined;
  const date = new Date(raw + "T00:00:00Z");
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

export function normalizeAprensecHashes(csv) {
  if (typeof csv !== "string" || !csv.trim()) throw new Error("aprensec_empty_feed");
  const lines = csv.replace(/^\uFEFF/, "").split(/\r?\n/).filter((line) => line.trim());
  if (lines.length < 2) throw new Error("aprensec_feed_missing_rows");

  const headers = parseCsvLine(lines[0]).map((name) => clean(name, 40).toLowerCase());
  const indexes = Object.fromEntries(headers.map((name, index) => [name, index]));
  if (!HASH_FIELDS.some(([field]) => Number.isInteger(indexes[field]))) {
    throw new Error("aprensec_hash_columns_missing");
  }

  const indicators = [];
  let rowsAccepted = 0;
  let latestListed = "";
  const counts = { sha256: 0, sha1: 0, md5: 0 };

  for (const line of lines.slice(1)) {
    const fields = parseCsvLine(line);
    const get = (name) => Number.isInteger(indexes[name]) ? clean(fields[indexes[name]], 500) : "";
    const family = get("family");
    const fileType = get("file_type");
    const research = get("research");
    const clamav = get("clamav");
    const yara = get("yara");
    const firstSeen = safeDate(get("first_seen"));
    const listed = safeDate(get("listed"));
    if (listed && listed > latestListed) latestListed = listed;

    let rowHadHash = false;
    for (const [algorithm, pattern] of HASH_FIELDS) {
      const value = get(algorithm).toLowerCase();
      if (!pattern.test(value)) continue;
      rowHadHash = true;
      counts[algorithm] += 1;
      const labels = [family, fileType].filter(Boolean).join(" / ");
      const evidence = [research && "research: " + research, clamav && "ClamAV: " + clamav, yara && "YARA: " + yara]
        .filter(Boolean).join("; ");
      indicators.push({
        value,
        indicator_type: "hash",
        severity: "high",
        status: "active",
        description: ("Aprensec malware hash; " + algorithm.toUpperCase() +
          (labels ? "; " + labels : "") + (evidence ? "; " + evidence : "")).slice(0, 500),
        tags: ["aprensec", "file-hash", algorithm, ...(family ? [family.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").slice(0, 60)] : [])],
        source: "Aprensec Intelligence",
        source_reference: FEED_URL,
        ...(firstSeen ? { first_seen: firstSeen } : {}),
        ...(listed ? { last_seen: listed } : {}),
        validation_status: "source_corroborated",
        validation_notes: "Aprensec states each listed file is confirmed as malware by two independent sources and checked against known-good files. CC0-1.0 data.",
        distributable: true,
      });
    }
    if (rowHadHash) rowsAccepted += 1;
  }

  if (!rowsAccepted) throw new Error("aprensec_no_valid_hashes");
  const deduped = [...new Map(indicators.map((item) => {
    const algorithm = HASH_FIELDS.find(([name]) => item.tags.includes(name))?.[0] || "unknown";
    return [algorithm + ":" + item.value, item];
  })).values()];

  return {
    indicators: deduped,
    rows_accepted: rowsAccepted,
    counts: {
      sha256: deduped.filter((item) => item.tags.includes("sha256")).length,
      sha1: deduped.filter((item) => item.tags.includes("sha1")).length,
      md5: deduped.filter((item) => item.tags.includes("md5")).length,
    },
    latest_listed: latestListed || null,
  };
}

export const APRENSEC_HASH_URL = FEED_URL;
