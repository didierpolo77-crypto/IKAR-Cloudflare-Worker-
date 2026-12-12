import test from "node:test";
import assert from "node:assert/strict";
import { normalizeCisaKev } from "../lib/cisa-kev.js";

test("CISA KEV parser maps valid CVEs and keeps ransomware status distinct", () => {
  const result = normalizeCisaKev({
    catalogVersion: "2026.12.12",
    count: 2,
    vulnerabilities: [
      {
        cveID: "CVE-2026-12345",
        vendorProject: "Vendor",
        product: "Product",
        vulnerabilityName: "Remote code execution",
        dateAdded: "2026-12-01",
        shortDescription: "An exploited vulnerability.",
        requiredAction: "Apply vendor updates.",
        dueDate: "2026-12-20",
        knownRansomwareCampaignUse: "Known",
      },
      { cveID: "CVE-2026-12346", vendorProject: "Other", product: "App", dateAdded: "2026-12-02" },
    ],
  });
  assert.equal(result.length, 2);
  assert.equal(result[0].indicator_type, "cve");
  assert.equal(result[0].severity, "high");
  assert.equal(result[0].status, "monitoring");
  assert.equal(result[0].validation_status, "pending");
  assert.equal(result[0].distributable, false);
  assert.match(result[0].tags, /ransomware-use-known/);
  assert.doesNotMatch(result[1].tags, /ransomware-use-known/);
});

test("CISA KEV parser rejects malformed catalog and count mismatch", () => {
  assert.throws(() => normalizeCisaKev({}), /cisa_kev_invalid_catalog/);
  assert.throws(() => normalizeCisaKev({ count: 2, vulnerabilities: [{ cveID: "CVE-2026-1234" }] }), /cisa_kev_catalog_count_mismatch/);
});

test("CISA KEV parser discards malformed CVE identifiers", () => {
  const result = normalizeCisaKev({ count: 1, vulnerabilities: [{ cveID: "not-a-cve" }] });
  assert.equal(result.length, 0);
});
