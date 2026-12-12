const FEED_URL = "https://misp.cert.ssi.gouv.fr/feed-misp/hashes.csv";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function clean(value, max = 300) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

export function normalizeCertFrHashes(csv) {
  if (typeof csv !== "string" || !csv.trim()) throw new Error("certfr_empty_feed");
  const lines = csv.replace(/^\uFEFF/, "").split(/\r?\n/).filter((line) => line.trim());
  if (!lines.length) throw new Error("certfr_empty_feed");

  const first = lines[0];
  const delimiter = [",", ";", "\t"].sort((a, b) =>
    first.split(b).length - first.split(a).length
  )[0];
  const indicators = [];
  for (const line of lines) {
    const fields = line.split(delimiter).map((field) => field.trim().replace(/^"|"$/g, ""));
    const sha1 = clean(fields[0], 64).toLowerCase();
    if (!/^[a-f0-9]{40}$/.test(sha1)) continue;
    const threatId = clean(fields[1], 80);
    const reference = UUID.test(threatId)
      ? FEED_URL.replace("/hashes.csv", "/" + threatId + ".json")
      : FEED_URL;
    indicators.push({
      value: sha1,
      indicator_type: "hash",
      severity: "medium",
      status: "active",
      description: "SHA-1 file indicator published by CERT-FR; threat ID: " + (threatId || "not_provided"),
      tags: ["cert-fr", "file-hash"],
      source_reference: reference,
    });
  }
  if (!indicators.length) throw new Error("certfr_no_valid_hashes");
  return [...new Map(indicators.map((item) => [item.value, item])).values()];
}
