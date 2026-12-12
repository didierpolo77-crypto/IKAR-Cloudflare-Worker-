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

## Sources deliberately not enabled

- Abuse.ch products (MalwareBazaar, ThreatFox and URLhaus) are excluded from the collector at the project owner's request. No Abuse.ch API key is required.
- ThreatCluster public feeds are not redistributed in IKAR: their terms require a separate license for redistribution in a product. Reconsider only after written permission or an appropriate license.
- Botvrij hash feeds are not enabled yet because an explicit license covering redistribution in IKAR has not been confirmed. The MISP project lists Botvrij as a feed provider, but that alone is not treated as a redistribution license.
- OffSeq Mirage's current public data page provides aggregate CVE, ASN and service feeds; it is useful for a separate vulnerability/network-intelligence catalogue, not a file-hash database. Do not count those records as malware hashes.

## Data quality and safety

- Only indicators, hashes and descriptive metadata are ingested; malware binaries are never downloaded.
- CIRCL imports only MISP attributes explicitly marked `to_ids`; unsupported or malformed values are discarded.
- SHA-256, SHA-1 and MD5 are validated independently and never relabelled as one another.
- Indicators are deduplicated by type and value.
- Provider errors are recorded as errors; an unavailable source is never reported as a clean result.
- No confidence probability is fabricated. CIRCL attributes receive a neutral medium severity unless a source-specific confidence mapping is added and tested.
- YARA rules remain disabled until independently validated. A release tag or GitHub asset URL alone is not proof that a rule pack is safe or compatible.

## Schedule limitation

The existing Vercel Hobby cron is daily. CIRCL processing uses a 72-hour overlap and a maximum of 40 recent events per run to reduce missed updates and limit runtime. The dashboard must show the last successful sync, records imported, source version and errors clearly.
