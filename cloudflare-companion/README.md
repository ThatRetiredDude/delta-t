# `Δt` (`delta-t`) Cloudflare Edge Companion (`Workers` + `D1` + Private `R2` Vault + Telemetry)

Edge companion for [`ThatRetiredDude/delta-t`](../README.md), keeping the core Python CLI & GitHub Action 100% standalone while adding:

- **Interactive Observatory & Live Playground (`GET /`):** Zero-install browser calculator for `Δt = τ_A − τ_D`, `[Δt_p10 .. Δt_p90]`, `CARVER-V/MT`, and CISA SSVC.
- **D1 Threat-Intel Mirror (`delta-t-intel`):** Sub-5ms lookups across CISA KEV, FIRST.org EPSS, cached advisories, and the 4,400-case empirical benchmark (`/api/v1/intel/:id`, `POST /api/v1/intel/batch`).
- **Dynamic SVG Shield Badges (`GET /badge/:owner/:repo/:cve.svg`):** Live tempo & SSVC badges for GitHub READMEs and PRs.
- **Locked Private R2 Vault (`delta-t-vault` via `/api/v1/vault/*`):** Public `r2.dev` access disabled (`enabled: false`). All reads, streaming uploads, listings, and deletes require `Authorization: Bearer <VAULT_ACCESS_KEY>` verified with constant-time Web Crypto (`SHA-256` + `crypto.subtle.timingSafeEqual`).
- **6-Hour Cron Feed Sync (`0 */6 * * *`):** Automatically refreshes CISA KEV & recent EPSS scores into D1 and archives snapshots into `delta-t-vault`.
- **Zero-PII Telemetry (`Workers Analytics Engine` + D1):** Tracks web UI & strictly opt-in (`--telemetry`) CLI CWE/MT distributions (never enabled by default in the CLI).

## Using the Fast Edge Mirror from the Python CLI (Optional)

```bash
# Single assessment accelerated via D1 mirror (zero NVD rate-limit waits):
delta-t assess \
  --repo vercel/next.js \
  --cve CVE-2025-29927 \
  --intel-mirror https://delta-t.phrdgjz6zd.workers.dev

# Batch scanner triage accelerated via D1 batch mirror:
delta-t batch \
  --repo . \
  --from trivy.json \
  --intel-mirror https://delta-t.phrdgjz6zd.workers.dev
```

## Accessing the Private R2 Vault (`delta-t-vault`)

```bash
# List vault objects
curl -H "Authorization: Bearer $DELTA_T_VAULT_KEY" \
  https://delta-t.phrdgjz6zd.workers.dev/api/v1/vault

# Upload an air-gap bundle or SARIF report into private R2 storage
curl -X PUT \
  -H "Authorization: Bearer $DELTA_T_VAULT_KEY" \
  -H "Content-Type: application/sarif+json" \
  --data-binary @delta-t.sarif \
  https://delta-t.phrdgjz6zd.workers.dev/api/v1/vault/reports/delta-t.sarif

# Download an object from private R2 storage
curl -H "Authorization: Bearer $DELTA_T_VAULT_KEY" \
  https://delta-t.phrdgjz6zd.workers.dev/api/v1/vault/intel/latest/cisa-kev.json -o cisa-kev.json
```
