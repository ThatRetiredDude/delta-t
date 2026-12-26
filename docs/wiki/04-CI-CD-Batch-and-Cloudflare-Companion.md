# 04 — CI/CD GitHub Action, Multi-Scanner Batch & Cloudflare Companion

[← Fusion Center & BYO-LLM](03-Fusion-Center-and-BYO-LLM.md) · [Back to Wiki Home](Home.md) · [Next: Complete A–Z Index →](05-CLI-Env-and-Rule-Index.md)

## Table of Contents
- [4.1 Reusable GitHub Action (`action.yml`) Reference](#41-reusable-github-action-actionyml-reference)
- [4.2 2D Policy Gates (`--fail-on` SSVC + `--fail-on-tempo` OODA)](#42-2d-policy-gates---fail-on-ssvc----fail-on-tempo-ooda)
- [4.3 SARIF v2.1.0 & GitHub Code Scanning Integration](#43-sarif-v210--github-code-scanning-integration)
- [4.4 Multi-Scanner Batch Ingestion & `devDependency` Reachability Pruning](#44-multi-scanner-batch-ingestion--devdependency-reachability-pruning)
- [4.5 Optional Cloudflare Edge Companion](#45-optional-cloudflare-edge-companion)

---

## 4.1 Reusable GitHub Action (`action.yml`) Reference

`ThatRetiredDude/delta-t@main` runs natively on GitHub-hosted and self-hosted runners with zero third-party `pip` dependencies, posting sticky Markdown PR summaries, exporting SARIF v2.1.0, and enforcing 2D SSVC + OODA tempo gates.

### Example Workflow (Trivy Scan → `delta-t` Batch Gate → GitHub Code Scanning)
```yaml
name: Δt Vulnerability Tempo Gate
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  delta-t-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Trivy FS Scan
        uses: aquasecurity/trivy-action@master
        with:
          scan-type: fs
          format: json
          output: trivy-results.json

      - name: Evaluate Δt, CARVER-V & CISA SSVC
        id: delta_t
        uses: ThatRetiredDude/delta-t@main
        with:
          target-repo: "."
          scanner-report: "trivy-results.json"
          exposure: "internet"
          mission-tier: "prod"
          comment: "true"
          sarif-file: "delta-t.sarif"
          fail-on-ssvc: "ACT"
          fail-on-tempo: "BEHIND"

      - name: Upload SARIF v2.1.0 to GitHub Security Tab
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: delta-t.sarif
```

### Action Inputs
| Input | Default | Description |
| :--- | :---: | :--- |
| `target-repo` | `"."` | Target repository (`"."`, `"owner/repo"`, or GitHub URL) |
| `path` | `""` | Optional monorepo subpath to scope AST & guardrail inspection |
| `cve` / `ghsa` | `""` | Single CVE or GHSA ID for live enrichment |
| `vrt` | `""` | Bugcrowd VRT priority (`P1`–`P5`) or VRT ID/alias (`idor`, `sqli`, etc.) |
| `scanner-report` | `""` | Path to Trivy, Grype, OSV-Scanner, Dependabot, `pip-audit`, SARIF, or CVE list |
| `cwe` / `cvss` | `""` | Explicit CWE ID(s) and CVSS v3.0/v3.1/v4.0 vector or numeric `CBS` |
| `asset-type` | `"auto"` | `auto` · `service` · `library` · `infra` · `cli` |
| `package` | `""` | Registry override as `ecosystem:name` (e.g. `pypi:requests`, `npm:express`) |
| `exposure` | `"auto"` | `auto` · `internet` · `auth-internet` · `internal` · `airgapped` |
| `mission-tier` | `"auto"` | `auto` · `hvasset` · `prod` · `internal` · `sandbox` |
| `data-sensitivity` | `"auto"` | `auto` · `secrets-pii` · `regulated` · `standard` · `public` |
| `epss` / `kev` / `poc` / `waf` | `""` | Explicit telemetry/guardrail overrides (`"true"` / `"false"` or float) |
| `kev-file` | `""` | Local CISA KEV JSON catalog path for air-gapped runners |
| `mt-overlay-mode` | `"hybrid"` | Numeric `CBS` formatting mode: `hybrid` · `prefix` · `compat` |
| `cvss-version` | `"3.1"` | Version prefix used only with `mt-overlay-mode: compat` (`3.0` · `3.1` · `4.0`) |
| `mt-only` / `offline` | `"false"` | Standalone `/MT` output mode / zero-network air-gapped mode |
| `sarif-file` | `"delta-t.sarif"` | Output path for SARIF v2.1.0 artifact |
| `comment` | `"false"` | Post/update sticky Markdown triage table on PRs or Issues |
| `fail-on-ssvc` | `""` | Fail step (`exit 2`) if SSVC $\ge$ `ACT` · `ATTEND` · `TRACK*` · `TRACK` |
| `fail-on-tempo` | `""` | Fail step (`exit 2`) if OODA tempo $\ge$ `BEHIND` · `CONTESTED` |
| `github-token` / `nvd-api-key` | `${{ github.token }}` / `""` | Optional API tokens for higher rate limits |

### Action Outputs
`carver-vector`, `cvss-mt-vector`, `mt-overlay`, `mt-score`, `delta-t-human`, `rho`, `ooda-status`, `ssvc-decision`, `raw-total`, `normalized-index`, `recommended-sla`, `sarif-path`, `json-path`.

---

## 4.2 2D Policy Gates (`--fail-on` SSVC + `--fail-on-tempo` OODA)

`delta-t` separates **regulatory urgency (`CISA SSVC`)** from **operational clock margin (`OODA / Δt`)**:
- `--fail-on ACT` — Blocks deploys only when an actively exploited / high-impact threat demands immediate `< 24h` action (`exit 2`).
- `--fail-on-tempo BEHIND` — Blocks deploys whenever adversary weaponization speed outpaces the repository's 80% guardrail deployment speed ($\rho < 0.67\times$, `exit 2`).
- `--fail-on-escalation` (on `ingest` / `fuse`) — Fails triage pipelines (`exit 3`) when a new submission chains with a prior stored finding to worsen `CVSS`, `CARVER-V`, `SSVC`, or `OODA`.

---

## 4.3 SARIF v2.1.0 & GitHub Code Scanning Integration

`--format sarif` and `--sarif-out <file>` emit strict **OASIS SARIF v2.1.0** documents (`src/delta_t/sarif.py`):
- Maps `CISA SSVC` decisions to GitHub Security alert severities (`ACT` → `error` / security-severity `9.5`, `ATTEND` → `warning` / `7.5`, `TRACK*` → `note` / `5.0`, `TRACK` → `note` / `2.5`).
- Anchors results to real repository manifest/entrypoint files (validating nested paths and rejecting non-existent paths) and embeds full `delta_t`, `carver_v`, `ssvc`, and `recommended_80pct_action` properties.

---

## 4.4 Multi-Scanner Batch Ingestion & `devDependency` Reachability Pruning

`delta-t batch --from <report>` auto-detects **7 scanner formats** with zero plugins:
1. **Aqua Trivy** JSON (`Results[].Vulnerabilities[]`)
2. **Anchore Grype** JSON (`matches[]`)
3. **Google OSV-Scanner** JSON (`results[].packages[].vulnerabilities[]`)
4. **GitHub Dependabot** REST/CLI JSON alerts
5. **PyPA `pip-audit`** JSON
6. **SARIF v2.1.0** (`runs[].results[]`)
7. **JSONL / Plaintext CVE/GHSA lists** (one ID per line)

### Deterministic Reachability Pruning
Before scoring, `delta-t` cross-references vulnerable package names against `package.json`, `pyproject.toml`, `requirements*.txt`, `Cargo.toml`, and `go.mod` plus live source imports:
- **`A-DEV-DEP-ONLY` / `E-DEV-DEP-ONLY`:** Packages declared *exclusively* in `devDependencies` / `[project.optional-dependencies].dev` / `[dev-dependencies]` and imported *only* inside `tests/` are capped at `A <= 2`, `E <= 2`, preventing test-runner CVEs from triggering false `ACT`/`ATTEND` production pages.
- **`A-PKG-UNIMPORTED`:** Transitive dependencies with zero direct import symbols in production code receive a `-1` Accessibility adjustment.

---

## 4.5 Optional Cloudflare Edge Companion

`delta-t` has **zero default phone-home**. For teams wanting sub-10ms edge threat-intel caching, a searchable historical observatory, dynamic README SVG badges, and encrypted artifact storage, [`cloudflare-companion/`](../../cloudflare-companion/README.md) deploys on Cloudflare Workers (`D1` + private `R2` + Cron Triggers):

- **Live All-Time Historical Findings Explorer (`1999–2026`, `428,094` Entries):** https://delta-t.phrdgjz6zd.workers.dev
  - Sub-5ms SQLite `FTS5` search across **Hall of Infamy (`43`)**, **Silent Killers (`551` `CVSS < 7.0` KEVs)**, **Paper Tigers (`8,146` `CVSS >= 9.0` low-EPSS `TRACK` findings)**, **Ransomware KEVs**, and **`254` Bugcrowd VRT** classes across `Prod (MT:4)` vs. `Federal HVA / Legacy (MT:2)`.
- **Opt-In 1-Round-Trip Intel Mirror:** `delta-t assess --repo owner/repo --cve CVE-2025-29927 --intel-mirror https://delta-t.phrdgjz6zd.workers.dev`
- **Dynamic SVG Tempo Badges:** `https://delta-t.phrdgjz6zd.workers.dev/badge/<owner>/<repo>/<CVE>.svg`
- **Private Encrypted R2 Vault (`/api/v1/vault/*`):** Public `r2.dev` disabled; protected by constant-time Web Crypto SHA-256 `timingSafeEqual` Bearer authentication.
