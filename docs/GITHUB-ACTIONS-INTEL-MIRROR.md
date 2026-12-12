# IKAR public threat-intelligence mirror

This branch introduces a GitHub Actions-based alternative to Vercel for scheduled feed collection.

## Workflow
- Manual test: Actions → **IKAR public threat-intelligence mirror** → Run workflow.
- Schedule: daily at 04:17 UTC.
- Output: `data/public-intel/manifest.json` and source snapshots, committed to this repository.
- No Base44 token, Vercel deployment, malware sample download, or Abuse.ch service is used.

## Initial source scope
- CISA Known Exploited Vulnerabilities: CVE vulnerability records (not malware file signatures).
- Aprensec hash CSV: MD5/SHA-1/SHA-256, license marked CC0 as stated by publisher.
- TweetFeed rolling-week hashes: MD5/SHA-256, community-reported and monitoring-only; license marked CC0 as stated by publisher.
- YARA Forge: latest release metadata only; no rule archive downloaded or counted as imported.

CERT-FR, CIRCL and OffSeq are intentionally deferred in this first pass until their redistribution terms and the exact data scope are independently confirmed. Publicly downloadable does not automatically mean redistributable.

## Activation
GitHub only runs scheduled workflows from the repository's default branch. This feature branch can be tested manually; the daily schedule starts only after the pull request is reviewed and merged into `main`.

## Safety
The collector validates response types, catalog counts and hash lengths, records source-specific failures, deduplicates by algorithm plus value, and never treats an unavailable feed as a clean result. Community indicators are not sufficient on their own to block files or network traffic.
