# `Δt` (`delta-t`) Cloudflare Edge Companion (`Workers` + `D1` + Private `R2` Vault + Telemetry)

Edge companion for [`ThatRetiredDude/delta-t`](../README.md), keeping the core Python CLI & GitHub Action 100% standalone while adding:

- **Multi-Page Observatory Web UI (`GET /`, `/triage`, `/ledger`, `/docs`):**
  - `/` — Product overview, interactive Two-Clock Race (`τ_A` vs `τ_D`), `/MT` & `CARVER-V` explainer, Fusion Center architecture, and 60-second tabbed Quickstart.
  - `/triage` — Zero-install live browser calculator for `Δt = τ_A − τ_D`, `[Δt_p10 .. Δt_p90]`, `CARVER-V/MT`, CISA SSVC, copyable SVG badges, and recent CISA KEV catalog.
  - `/ledger` — Searchable 428,094-entry All-Time Historical Findings Explorer (`1999–2026`) and verified Census benchmarks.
  - `/docs` — Operator glossary, CLI & exit code reference, Fusion Center BYO-LLM guide, GitHub Action YAML, and Edge API / R2 Vault reference.
- **Searchable All-Time Historical Findings Ledger (`1999–2026`, `428,094` Entries / `856,188` Dual-Posture Assessments via `/api/v1/ledger/search` & `/api/v1/ledger/:id`):** Pre-scored SQLite B-tree + `FTS5` full-text search across every non-rejected CVE from 1999 to 2026 (CVSS v4.0, v3.1, v3.0, and 1999–2016 CVSS v2.0 via honest numeric `CBS`) plus all 254 official Bugcrowd VRT classes — featuring 1-click filters for **Hall of Infamy (`43`)**, **Silent Killers (`551` `CVSS < 7.0` exploited `ACT`/`ATTEND`)**, **Paper Tigers (`8,146` `CVSS >= 9.0` low-EPSS `TRACK`)**, **Ransomware KEVs**, and **Bugcrowd VRT (`P1–P5`)**.
- **D1 Threat-Intel Mirror (`delta-t-intel`):** Sub-5ms lookups across `340,672` cached advisories, `340,002` FIRST.org EPSS scores, `1,867` CISA KEVs, and verified benchmark runs (`/api/v1/intel/:id`, `POST /api/v1/intel/batch`).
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
  --intel-mirror https://deltat.dev

# Batch scanner triage accelerated via D1 batch mirror:
delta-t batch \
  --repo . \
  --from trivy.json \
  --intel-mirror https://deltat.dev
```

## Accessing the Private R2 Vault (`delta-t-vault`)

```bash
# List vault objects
curl -H "Authorization: Bearer $DELTA_T_VAULT_KEY" \
  https://deltat.dev/api/v1/vault

# Upload an air-gap bundle or SARIF report into private R2 storage
curl -X PUT \
  -H "Authorization: Bearer $DELTA_T_VAULT_KEY" \
  -H "Content-Type: application/sarif+json" \
  --data-binary @delta-t.sarif \
  https://deltat.dev/api/v1/vault/reports/delta-t.sarif

# Download an object from private R2 storage
curl -H "Authorization: Bearer $DELTA_T_VAULT_KEY" \
  https://deltat.dev/api/v1/vault/intel/latest/cisa-kev.json -o cisa-kev.json
```
