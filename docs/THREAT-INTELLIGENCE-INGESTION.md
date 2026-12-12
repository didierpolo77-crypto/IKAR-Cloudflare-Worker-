# IKAR automated threat-intelligence ingestion

## Architecture

Vercel runs the scheduled collector and sends normalized, bounded batches to the authenticated Base44 route:

- Collector: `GET /api/cron/threat-intel-sync`
- Base44 receiver: `POST /api/threat-intel-ingest`
- Schedule: once daily at 04:00 UTC (Vercel Hobby-compatible).

The collector requires the Vercel Cron authorization header backed by `CRON_SECRET`. The Base44 receiver uses the server-side `IKAR_INGEST_TOKEN`; Vercel uses the matching `BASE44_INGEST_TOKEN`. Neither credential is shipped to Android.

## Active sources

| Provider | Data | Update / limits | License and handling |
| --- | --- | --- | --- |
| CERT-FR public MISP | SHA-1 file hashes and threat references | Public CSV; fetched on each scheduled run | TLP:CLEAR public feed. SHA-1 stays separate from SHA-256. |
| CIRCL OSINT MISP | to_ids hashes, IPs, domains and URLs | Daily feed; collector checks the last 72 hours and processes at most 40 recent events per run | CC BY 4.0; attribution retained in source tags and event references. |
| YARA Forge Full | Latest release metadata | GitHub release metadata only | Rules are not counted as imported until the archive is downloaded, checksum-verified, compiled and tested with the Android engine. |
| OffSeq Mirage | IPv4, payload/C2 URLs, SHA-256 payload hashes, exploited/exposed CVEs | Daily snapshot; IP/URL lists cover 7 days, hash list 30 days, CVE list 7 days | CC BY 4.0; attribution retained. Indicators are monitoring-only, pending validation and non-distributable by default. Current SHA-256 list may be empty. |
| CISA KEV | CVEs known to be exploited in the wild | Full JSON catalog checked daily; catalog version and count verified | Public CISA catalog; CVEs are vulnerability intelligence, not malware file hashes. Imported entries remain monitoring/pending and are not treated as proof that the phone is vulnerable. |
| Aprensec Intelligence | SHA-256, SHA-1 and MD5 malware file hashes, with family and evidence metadata | CSV refreshed daily; collector fetches once daily | CC0 1.0; provider states each entry is confirmed by two independent sources and checked against known-good files. Imported as source-corroborated, distributable hash indicators. |

## Sources deliberately not enabled

- Abuse.ch products (MalwareBazaar, ThreatFox and URLhaus) are excluded from the collector at the project owner's request. No Abuse.ch API key is required.
- ThreatCluster is deferred: its public feeds are limited to own-environment/non-commercial community defense; embedding or redistributing them in a product/service requires a license, and systematic corpus replication is prohibited.
- Botvrij hash feeds are not enabled yet because an explicit license covering redistribution in IKAR has not been confirmed. The MISP project lists Botvrij as a feed provider, but that alone is not treated as a redistribution license.
- Botvrij hash feeds remain deferred until its redistribution terms are clarified. MISP lists Botvrij as a public OSINT feed, but that listing alone does not grant product redistribution rights.
- ThreatCluster is deferred: public feeds are restricted to own-environment/non-commercial community defense; embedding or redistributing them in a product/service requires a license, and systematic corpus replication is prohibited.
- ThreatView.io hashes are not enabled yet: the feeds are publicly accessible, but its published community-feed pages do not provide a clear data redistribution license. A feed being free to download is not treated as permission to redistribute it inside IKAR.
- ThreatCluster remains excluded from IKAR distribution: its website says the free feed is for own-environment/non-commercial community defense and requires a license for redistribution in a commercial product or service.

## Data quality and safety

- Only indicators, hashes and descriptive metadata are ingested; malware binaries are never downloaded.
- CIRCL imports only MISP attributes explicitly marked `to_ids`; unsupported or malformed values are discarded.
- OffSeq values are validated by type; its short-lived IP/URL observations remain `monitoring`, with `validation_status=pending` and `distributable=false` until independent validation.
- CISA KEV CVEs are vulnerability indicators, not file signatures; they remain `monitoring` and require matching against the phone's installed software before any device-level warning.
- TweetFeed MD5 and SHA-256 are kept separate through algorithm tags and exact-length validation. TweetFeed explicitly states that its community reports are not independently verified; entries remain pending and must never be treated as confirmed malware solely because they appear in the feed.
- Aprensec CSV imports SHA-256, SHA-1 and MD5 independently, validates exact lengths, preserves family/evidence/date metadata and deduplicates by algorithm plus value. The source states its CC0 dataset contains files confirmed by two independent sources and checked against known-good files.
- SHA-256, SHA-1 and MD5 are validated independently and never relabelled as one another.
- Indicators are deduplicated by type and value.
- Provider errors are recorded as errors; an unavailable source is never reported as a clean result.
- No confidence probability is fabricated. CIRCL attributes receive a neutral medium severity unless a source-specific confidence mapping is added and tested.
- YARA rules remain disabled until independently validated. A release tag or GitHub asset URL alone is not proof that a rule pack is safe or compatible.

## Schedule limitation

The existing Vercel Hobby cron is daily. CIRCL processing uses a 72-hour overlap and a maximum of 40 recent events per run to reduce missed updates and limit runtime. OffSeq feeds are daily snapshots; the 7-day and 30-day windows are preserved as context. CISA KEV is checked daily using its declared catalog version and record count. TweetFeed uses its rolling seven-day type-filtered API windows once daily; this overlap catches delayed community reports while keeping the pull bounded. Aprensec is fetched daily from its CC0 CSV and reports unique imported hashes by algorithm. The dashboard must show the last successful sync, records imported, source version and errors clearly.
