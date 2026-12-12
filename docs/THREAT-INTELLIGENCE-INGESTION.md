# IKAR automated threat-intelligence ingestion

## Architecture

Vercel runs the scheduled collector and sends normalized, bounded batches to the authenticated Base44 route:

- Collector: `GET /api/cron/threat-intel-sync`
- Base44 receiver: `POST /api/threat-intel-ingest`
- Schedule: once daily at 04:00 UTC (Vercel Hobby-compatible).

The collector requires the Vercel Cron authorization header backed by `CRON_SECRET`. The Base44 receiver uses the server-side `IKAR_INGEST_TOKEN`; Vercel uses the matching `BASE44_INGEST_TOKEN`. Neither credential is shipped to Android.

## Sources and coverage

| Provider | Query | Coverage and caveat |
| --- | --- | --- |
| MalwareBazaar | `recent_detections`, 48 hours | SHA-256 and metadata for recent family-labelled samples. It does not download samples and does not include every unlabelled submission. |
| URLhaus | `/v1/urls/recent/` | Recent malicious URLs (up to the provider's recent-feed limit); hostnames are stored separately. Offline URLs are retained as monitoring indicators, not treated as currently online. |
| ThreatFox | `get_iocs`, 1 day | Recent IOCs; original confidence values are retained. Provider expiration and API rules apply. |
| YARA Forge | Latest GitHub release metadata | Metadata only. The Full archive is not activated or represented as imported until its exact artifact is downloaded, checksum-verified, compiled with the Android YARA engine and tested. |\n| CERT-FR MISP public feed | `hashes.csv` | Public SHA-1 file hashes with threat references. Imported as SHA-1 indicators, never mislabeled as SHA-256. TLP:CLEAR public feed. |

The collector uses the existing abuse.ch Auth-Key configured as `URLHAUS_AUTH_KEY` in Production and in the collector's Preview branch environment. URLhaus, ThreatFox and MalwareBazaar require an Auth-Key for their community APIs. CERT-FR is a separate public MISP feed and does not use the abuse.ch key. Its `hashes.csv` records are SHA-1 values; they must remain SHA-1 and must not be promoted into the SHA-256 malware-hash catalogue.

## Safety and data quality

- Only indicators, hashes and descriptive metadata are ingested; malware binaries are never downloaded.\n- CERT-FR's public feed is labelled TLP:CLEAR by CERT-FR; its SHA-1 records are stored as generic hash indicators, separate from SHA-256 records.\n- OpenPhish Community Feed is not enabled: its free tier is restricted to personal/academic research and does not permit redistribution or business-operation use.
- SHA-256 is the malware-file deduplication key. Indicator values are deduplicated per source.
- Provider errors are recorded as errors; an unavailable source is never reported as a clean result.
- Source confidence is stored only when supplied by the provider. No confidence probability is fabricated.
- The Base44 ingest endpoint validates types, lengths, SHA-256 syntax, payload size and batch size.
- YARA rules remain disabled until independently validated. A release tag or GitHub asset URL alone is not proof that a rule pack is safe or compatible.

## Schedule limitation

Vercel Hobby cron jobs are configured daily. URLhaus provides a rolling recent window and ThreatFox is queried with a one-day lookback. MalwareBazaar uses a 48-hour recent-detections window to provide overlap if a daily run is delayed. A missed run can still create a gap; the dashboard must show the last successful sync and errors clearly.
