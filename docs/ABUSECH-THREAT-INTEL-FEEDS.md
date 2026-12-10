# IKAR abuse.ch threat-intelligence feeds

The scheduled Vercel collector uses the same abuse.ch `Auth-Key` header for all three community APIs. The key stays server-side; it must never be sent to the Android app or written into a public response.

## Feed requests

| Provider | Request | Data retained |
|---|---|---|
| MalwareBazaar | HTTP POST to `https://mb-api.abuse.ch/api/v1/` with `query=recent_detections` and `hours=48` | SHA-256/SHA-1/MD5 and sample metadata only |
| ThreatFox | HTTP POST to `https://threatfox-api.abuse.ch/api/v1/` with `query=get_iocs` and `days=1` | IOC, type, source confidence when valid, malware family and timestamps |
| URLhaus | HTTP GET to `https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/` | URLs, hostnames, online/offline state, tags and date added |

All three requests require `Auth-Key: <ABUSECH_AUTH_KEY>`. The collector reads `ABUSECH_AUTH_KEY` first and falls back to the legacy `URLHAUS_AUTH_KEY` variable. Keep the key in Vercel Environment Variables only.

## Data-quality rules

- MalwareBazaar ingestion is metadata-only. IKAR does not download, unzip, store or distribute malware samples.
- SHA-256 is the canonical malware-hash deduplication key. Malformed hashes are discarded.
- ThreatFox confidence is retained only when the API supplies an integer from 0 to 100. No local score is invented.
- ThreatFox IOC expiration is respected; the API excludes indicators older than six months.
- URLhaus online URLs are marked active. Offline or unknown-status URLs are marked monitoring, never active.
- IP addresses are not duplicated as domain indicators.
- Missing source timestamps remain missing. Import time is tracked separately from first-seen/last-seen.
- Newly ingested records remain pending and non-distributable until separate validation.

## 403 troubleshooting

A `provider_http_403` means the upstream abuse.ch request was rejected. Because all three providers share the same Auth-Key, first verify that the Vercel Production value is a current abuse.ch Auth-Key and that it is available to the deployment running the cron. Do not paste the key into source code, logs, chat, or the Android APK.

A successful GitHub test suite validates parsing and normalization only; it does not prove that the live Auth-Key works. A feed is operational only after a real authenticated sync reports HTTP success and records are confirmed in Base44.
