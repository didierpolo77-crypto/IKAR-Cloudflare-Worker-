const CVE = /^CVE-\d{4}-\d{4,19}$/;

function clean(value, max = 1000) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

export function normalizeCisaKev(payload) {
  if (!payload || typeof payload !== "object" || !Array.isArray(payload.vulnerabilities)) {
    throw new Error("cisa_kev_invalid_catalog");
  }
  const indicators = [];
  for (const item of payload.vulnerabilities) {
    const value = clean(item?.cveID, 40).toUpperCase();
    if (!CVE.test(value)) continue;
    const vendor = clean(item.vendorProject, 160);
    const product = clean(item.product, 160);
    const name = clean(item.vulnerabilityName, 240);
    const description = clean(item.shortDescription, 700);
    const action = clean(item.requiredAction, 300);
    const ransomware = clean(item.knownRansomwareCampaignUse, 20);
    indicators.push({
      value,
      indicator_type: "cve",
      severity: "high",
      status: "monitoring",
      source: "CISA KEV",
      source_reference: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
      description: [vendor, product, name, description, action].filter(Boolean).join(" | ").slice(0, 1000),
      tags: ["cisa-kev", "known-exploited", ...(ransomware === "Known" ? ["ransomware-use-known"] : [])].join(","),
      first_seen: item.dateAdded ? new Date(item.dateAdded + "T00:00:00.000Z").toISOString() : undefined,
      validation_status: "pending",
      validation_notes: "CISA KEV confirms known exploitation; affected-product matching and remediation still require local verification.",
      distributable: false,
    });
  }
  if (payload.count !== undefined && Number(payload.count) !== payload.vulnerabilities.length) {
    throw new Error("cisa_kev_catalog_count_mismatch");
  }
  return [...new Map(indicators.map((item) => [item.value, item])).values()];
}
