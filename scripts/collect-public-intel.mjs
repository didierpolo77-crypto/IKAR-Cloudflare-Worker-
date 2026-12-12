import { mkdir, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";

const OUT = new URL("../data/public-intel/", import.meta.url);
const MAX_BYTES = 24 * 1024 * 1024;
const UA = "IKAR-Public-Intel-Mirror/1.0";
const now = new Date().toISOString();

async function fetchText(url, maxBytes = MAX_BYTES) {
  const response = await fetch(url, {
    headers: { "User-Agent": UA, Accept: "application/json,text/csv,text/plain,*/*" },
    signal: AbortSignal.timeout(45000),
  });
  if (!response.ok) throw new Error("http_" + response.status);
  const text = await response.text();
  if (Buffer.byteLength(text, "utf8") > maxBytes) throw new Error("response_too_large");
  if (/^\s*<!doctype html|^\s*<html/i.test(text)) throw new Error("html_instead_of_feed");
  return { text, lastModified: response.headers.get("last-modified") };
}

function sha256(text) {
  return createHash("sha256").update(text).digest("hex");
}
function clean(value, max = 1000) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}
function parseCsvLine(line) {
  const out = [];
  let field = "", quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === '"' && quoted && line[i + 1] === '"') { field += '"'; i++; }
    else if (c === '"') quoted = !quoted;
    else if (c === "," && !quoted) { out.push(field); field = ""; }
    else field += c;
  }
  out.push(field);
  return out;
}
async function save(name, value) {
  const body = JSON.stringify(value);
  await writeFile(new URL(name, OUT), body + "\n");
  return { file: name, records: Array.isArray(value.records) ? value.records.length : 1, sha256: sha256(body) };
}
const statuses = {};

async function cisaKev() {
  const url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
  const { text, lastModified } = await fetchText(url, 16 * 1024 * 1024);
  const data = JSON.parse(text);
  if (!Array.isArray(data.vulnerabilities) || Number(data.count) !== data.vulnerabilities.length || !data.catalogVersion) {
    throw new Error("invalid_catalog_or_count_mismatch");
  }
  const records = data.vulnerabilities.flatMap((v) => {
    const cve = clean(v.cveID, 40).toUpperCase();
    if (!/^CVE-\d{4}-\d{4,19}$/.test(cve)) return [];
    return [{
      value: cve, indicator_type: "cve", source: "CISA KEV",
      vendor: clean(v.vendorProject, 160), product: clean(v.product, 160),
      name: clean(v.vulnerabilityName, 240), date_added: clean(v.dateAdded, 20),
      known_ransomware_use: clean(v.knownRansomwareCampaignUse, 20),
      status: "monitoring", validation_status: "pending",
      note: "CVE vulnerability intelligence; not a malware file signature and not proof the device is affected.",
    }];
  });
  if (!records.length) throw new Error("no_valid_cve_records");
  const saved = await save("cisa-kev.json", { source: "CISA KEV", fetched_at: now, version: data.catalogVersion, released: data.dateReleased, declared_count: data.count, records });
  statuses.cisa_kev = { status: "success", version: data.catalogVersion, records: records.length, last_modified: lastModified, ...saved };
}

async function aprensec() {
  const url = "https://www.aprensec.com/feeds/hashes/malware/aprensec-malware.csv";
  const { text, lastModified } = await fetchText(url);
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/).filter((x) => x.trim());
  if (lines.length < 2) throw new Error("empty_csv");
  const headers = parseCsvLine(lines[0]).map((x) => clean(x, 40).toLowerCase());
  const indexes = Object.fromEntries(headers.map((x, i) => [x, i]));
  const specs = [["sha256", 64], ["sha1", 40], ["md5", 32]];
  if (!specs.some(([key]) => Number.isInteger(indexes[key]))) throw new Error("hash_columns_missing");
  const map = new Map();
  for (const line of lines.slice(1)) {
    const row = parseCsvLine(line);
    const get = (key) => Number.isInteger(indexes[key]) ? clean(row[indexes[key]], 500) : "";
    for (const [algorithm, length] of specs) {
      const value = get(algorithm).toLowerCase();
      if (!new RegExp("^[a-f0-9]{" + length + "}$").test(value)) continue;
      map.set(algorithm + ":" + value, {
        value, algorithm, indicator_type: "file_hash", source: "Aprensec Intelligence",
        family: get("family"), file_type: get("file_type"),
        first_seen: get("first_seen"), listed: get("listed"),
        status: "monitoring", validation_status: "source_corroborated",
        license: "CC0-1.0",
        note: "Source describes its dataset as CC0 and states entries are corroborated; independently validate before blocking.",
      });
    }
  }
  const records = [...map.values()];
  if (!records.length) throw new Error("no_valid_hashes");
  const saved = await save("aprensec-hashes.json", { source: "Aprensec Intelligence", fetched_at: now, license: "CC0-1.0 (as stated by source)", last_modified: lastModified, counts: Object.fromEntries(specs.map(([a]) => [a, records.filter((r) => r.algorithm === a).length])), records });
  statuses.aprensec = { status: "success", records: records.length, last_modified: lastModified, ...saved };
}

async function tweetfeed() {
  const base = "https://api.tweetfeed.live/v1/week/";
  const [md5, sha256] = await Promise.all([
    fetchText(base + "md5", 8 * 1024 * 1024),
    fetchText(base + "sha256", 8 * 1024 * 1024),
  ]);
  const md5Rows = JSON.parse(md5.text), shaRows = JSON.parse(sha256.text);
  if (!Array.isArray(md5Rows) || !Array.isArray(shaRows)) throw new Error("invalid_json_arrays");
  const records = [];
  for (const [algorithm, rows, length] of [["md5", md5Rows, 32], ["sha256", shaRows, 64]]) {
    for (const row of rows) {
      const value = clean(row?.value, 128).toLowerCase();
      if (clean(row?.type, 20).toLowerCase() !== algorithm || !new RegExp("^[a-f0-9]{" + length + "}$").test(value)) continue;
      records.push({
        value, algorithm, indicator_type: "file_hash", source: "TweetFeed",
        reported_by: clean(row?.user, 80), reported_at: clean(row?.date, 40),
        tags: Array.isArray(row?.tags) ? row.tags.map((x) => clean(x, 60)).filter(Boolean).slice(0, 20) : [],
        status: "monitoring", validation_status: "pending",
        license: "CC0-1.0 (as stated by source)",
        note: "Community-reported hash; source does not independently verify maliciousness. Never block solely on this feed.",
      });
    }
  }
  const unique = [...new Map(records.map((r) => [r.algorithm + ":" + r.value, r])).values()];
  const saved = await save("tweetfeed-hashes.json", { source: "TweetFeed", fetched_at: now, window: "rolling 7 days", license: "CC0-1.0 (as stated by source)", counts: { md5: unique.filter((r) => r.algorithm === "md5").length, sha256: unique.filter((r) => r.algorithm === "sha256").length }, records: unique });
  statuses.tweetfeed = { status: "success", records: unique.length, ...saved };
}

async function yaraForgeMetadata() {
  const { text } = await fetchText("https://api.github.com/repos/YARAHQ/yara-forge/releases/latest", 2 * 1024 * 1024);
  const release = JSON.parse(text);
  if (!release.tag_name) throw new Error("release_tag_missing");
  const asset = (release.assets || []).find((x) => /full/i.test(clean(x.name, 200)));
  const record = { source: "YARA Forge Full", fetched_at: now, version: release.tag_name, published_at: release.published_at || null, full_asset_name: asset?.name || null, full_asset_url: asset?.browser_download_url || null, rules_downloaded: false, rules_imported: 0, note: "Metadata only. Rules are not redistributed or counted as imported by this workflow." };
  const saved = await save("yara-forge-release.json", record);
  statuses.yara_forge = { status: "metadata_only", version: release.tag_name, rules_imported: 0, ...saved };
}

await mkdir(OUT, { recursive: true });
for (const [name, run] of [["cisa_kev", cisaKev], ["aprensec", aprensec], ["tweetfeed", tweetfeed], ["yara_forge", yaraForgeMetadata]]) {
  try { await run(); }
  catch (error) { statuses[name] = { status: "failed", error: clean(error?.message || "unknown_error", 180) }; }
}
const manifest = {
  product: "IKAR public threat-intelligence mirror",
  generated_at: now,
  architecture: "GitHub Actions scheduled collector; snapshots published in this repository",
  sources: statuses,
  limitations: [
    "CVE records are vulnerability intelligence, not malware file hashes.",
    "TweetFeed entries are community reports and remain unverified/monitoring-only.",
    "Aprensec and TweetFeed license labels are reproduced as stated by their publishers; verify terms before commercial redistribution.",
    "YARA Forge is metadata-only; no YARA rules are downloaded or imported here.",
    "CERT-FR, CIRCL and OffSeq are deliberately not mirrored in this first pass pending a separate redistribution/terms review.",
    "No Abuse.ch feeds are used.",
  ],
};
await save("manifest.json", manifest);
console.log(JSON.stringify(manifest, null, 2));
if (!Object.values(statuses).some((x) => x.status === "success" || x.status === "metadata_only")) {
  throw new Error("all_sources_failed");
}
