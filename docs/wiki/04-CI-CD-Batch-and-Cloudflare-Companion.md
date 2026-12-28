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

`ThatRetiredDude/delta-t@v0` runs natively on GitHub-hosted and self-hosted runners with zero third-party `pip` dependencies, posting sticky Markdown PR summaries, exporting SARIF v2.1.0, and enforcing 2D SSVC + OODA tempo gates. For PR supply-chain safety, `action.yml` executes inside an isolated runner script (`python3 -S "${GITHUB_ACTION_PATH}/scripts/run_action.py"`) that skips `site` initialization and strips `""`/`.` from `sys.path` before stdlib/package imports—preventing untrusted PR checkouts from shadowing `delta_t/`, `json.py`, `os.py`, or `sitecustomize.py`—and passes all Action inputs via environment variables rather than raw shell interpolation.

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

      - name: Evaluate Δt, CARVER-V & SSVC
        id: delta_t
        uses: ThatRetiredDude/delta-t@v0
        with:
          target-repo: "."
          scanner-report: "trivy-results.json"
          exposure: "internet"
          mission-tier: "prod"
          ssvc-role: "deployer"
          mission-impact: "mission_failure"
          comment: "true"
          sarif-file: "delta-t.sarif"
          fail-on-ssvc: "IMMEDIATE"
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
| `contact-observed` | `""` | Assert an observed exploit attempt in local/perimeter telemetry (`"true"` / `"false"`, even if blocked/unsuccessful) |
| `clock-origin` | `""` | Operational OODA clock-start regime: `unknown` · `defect-introduction` · `private-discovery` · `public-disclosure` · `contact-observed` |
| `kev-file` | `""` | Local CISA KEV JSON catalog path for air-gapped runners |
| `intel-mirror` | `""` | Optional Δt Cloudflare D1 mirror base URL (e.g. `https://deltat.dev`) for sub-10ms KEV/EPSS/advisory lookup |
| `mt-overlay-mode` | `"hybrid"` | Numeric `CBS` formatting mode: `hybrid` · `prefix` · `compat` |
| `cvss-version` | `"3.1"` | Version prefix used only with `mt-overlay-mode: compat` (`3.0` · `3.1` · `4.0`) |
| `mt-only` / `offline` | `"false"` | Standalone `/MT` output mode / zero-network air-gapped mode |
| `ssvc-role` | `""` | SSVC tree: `coordinator` (CISA v2.0.3) or `deployer` (CERT/CC 72-row v1.0.0); empty inherits from explicit `config` or defaults to `coordinator` |
| `ssvc-exposure` / `safety-impact` / `mission-impact` / `strict-ssvc` | `""` | CERT/CC Deployer inputs (`small\|controlled\|open`, safety/mission impact overrides, and fail-closed `strict-ssvc: "true"`) |
| `tau-d-minutes` / `mt-evidence-level` / `mt-evidence-ref` / `eta` | `""` | Operator-asserted (`evidence_provenance: "operator_asserted"`) defender latency override, canonical 5-tier evidence level, reference ID, and containment factor $\eta$ |
| `config` | `""` | Explicit path to a `.delta-t.toml` config file (never auto-loaded; loaded via descriptor-safe `O_NOFOLLOW` + `fstat`; rejected fail-closed if resolving inside the scanned repo unless `trust-repo-config: "true"`) |
| `trust-repo-config` | `"false"` | Explicit opt-in (`"true"`) required before `action.yml` permits `config` to resolve inside the scanned target repository checkout |
| `sarif-file` | `"delta-t.sarif"` | Output path for SARIF v2.1.0 artifact |
| `comment` | `"false"` | Post/update sticky Markdown triage table on PRs or Issues |
| `fail-on-ssvc` | `""` | Fail step (`exit 2`) if SSVC $\ge$ `ACT` · `ATTEND` · `TRACK*` · `TRACK` (or Deployer `IMMEDIATE` · `OUT-OF-CYCLE` · `SCHEDULED` · `DEFER`) |
| `fail-on-tempo` | `""` | Fail step (`exit 2`) if OODA tempo $\ge$ `BEHIND` · `CONTESTED` (caps `evidence_level == "static"` at `MT:3` / `48h` by default) |
| `allow-static-tempo-gate` | `"false"` | Explicit opt-in (`"true"`) allowing static-only repo evidence (`MT:4`–`5`) to satisfy `fail-on-tempo` without operator confirmation (`waf` / `tau-d-minutes` / `config`) |
| `github-token` / `nvd-api-key` | `${{ github.token }}` / `""` | Optional API tokens for higher rate limits |

### Action Outputs
`carver-vector`, `cvss-mt-vector`, `mt-overlay`, `mt-score`, `delta-t-human`, `rho`, `ooda-status`, `ssvc-decision`, `raw-total`, `normalized-index`, `recommended-sla`, `sarif-path`, `json-path`.

<p align="center">
  <img src="https://raw.githubusercontent.com/ThatRetiredDude/delta-t/main/assets/delta-t-ci-gate.png" alt="delta-t GitHub Action PR summary in CERT/CC Deployer v1.0.0 mode, SARIF v2.1.0, and CI policy gate" width="900">
</p>

---

## 4.2 2D Policy Gates (`--fail-on` SSVC + `--fail-on-tempo` OODA)

`delta-t` separates **regulatory urgency (`CISA SSVC`)** from **operational clock margin (`OODA / Δt`)**:
- `--fail-on ACT` — Blocks deploys only when an actively exploited / high-impact threat demands immediate `< 24h` action (`exit 2`). Accepts both Coordinator (`ACT|ATTEND|TRACK*|TRACK`) and Deployer (`IMMEDIATE|OUT-OF-CYCLE|SCHEDULED|DEFER`) verbs.
- `--fail-on-tempo BEHIND` — Blocks deploys whenever adversary weaponization speed outpaces the repository's 80% guardrail deployment speed ($\rho < 0.67\times$, `exit 2`). To prevent PRs from bypassing tempo gates with unverified static files, static-only repo evidence (`evidence_level == "static"`) is floored at **`MT:3` (`48h` / `2,880m`)** during `--fail-on-tempo` evaluation unless explicitly opted in via `--allow-static-tempo-gate` (Action input `allow-static-tempo-gate: "true"`) or operator-confirmed (`--waf` / `--tau-d-minutes` / `--config`).
- `--fail-on-escalation` (on `ingest` / `fuse`) — Fails triage pipelines (`exit 3`) when a new submission chains with a prior stored finding to worsen `CVSS`, `CARVER-V`, `SSVC`, or `OODA`.

---

## 4.3 SARIF v2.1.0 & GitHub Code Scanning Integration

`--format sarif` and `--sarif-out <file>` emit strict **OASIS SARIF v2.1.0** documents (`src/delta_t/sarif.py`):
- Maps both Coordinator and Deployer SSVC decisions to SARIF alert levels (`ACT`, `ATTEND`, `IMMEDIATE`, `OUT-OF-CYCLE` → `error`; `TRACK*`, `SCHEDULED` → `warning`; `TRACK`, `DEFER` → `note`) and emits `security-severity` from the normalized `0.0–10.0` CARVER-V index (`cv.normalized_index`).
- Anchors results to real repository manifest/entrypoint files (validating nested paths and rejecting traversal/non-existent paths) and embeds full `delta_t`, `carver_v_vector`, `ssvc_decision_tree`, `mt_evidence_level`, `clock_origin`, `contact_observed` (with `ooda/contact-observed` tag when asserted), and `recommended_sla` properties.

---

## 4.4 Multi-Scanner Batch Ingestion & `devDependency` Reachability Pruning

`delta-t batch --from <report>` auto-detects **9 scanner & SBOM formats** with zero plugins:
1. **Aqua Trivy** JSON (`Results[].Vulnerabilities[]`)
2. **Anchore Grype** JSON (`matches[]`)
3. **Google OSV-Scanner** JSON (`results[].packages[].vulnerabilities[]`)
4. **GitHub Dependabot** REST/CLI JSON alerts
5. **PyPA `pip-audit`** / `npm-audit` JSON
6. **SARIF v2.1.0** (`runs[].results[]`)
7. **CycloneDX JSON SBOM** (`bomFormat: "CycloneDX"`)
8. **SPDX JSON SBOM** (`spdxVersion: "SPDX-*"`)
9. **JSONL / Plaintext CVE/GHSA lists** (one ID per line)

Supports monorepo workspace resolution (`pnpm-workspace.yaml`, `package.json`, `Cargo.toml`, `go.work`), optional **OpenVEX v0.2.0 (`--vex-out`)** (`not_affected` for pruned `devDependencies`), and standalone **Executive HTML reports (`--html-out`)**.

<p align="center">
  <img src="https://raw.githubusercontent.com/ThatRetiredDude/delta-t/main/assets/delta-t-batch.png" alt="delta-t multi-scanner batch triage with devDependency reachability pruning" width="900">
</p>

### Deterministic Reachability Pruning
Before scoring, `delta-t` cross-references vulnerable package names against `package.json`, `pyproject.toml`, `requirements*.txt`, `Cargo.toml`, and `go.mod` plus live source imports:
- **`A-DEV-DEP-ONLY` / `E-DEV-DEP-ONLY`:** Packages declared *exclusively* in `devDependencies` / `[project.optional-dependencies].dev` / `[dev-dependencies]` and imported *only* inside `tests/` are capped at `A <= 2`, `E <= 2`, preventing test-runner CVEs from triggering false `ACT`/`ATTEND` production pages.
- **`A-PKG-UNIMPORTED`:** Transitive dependencies with zero direct import symbols in production code receive a `-1` Accessibility adjustment.

---

## 4.5 Optional Cloudflare Edge Companion

`delta-t` has **zero default phone-home**. For teams wanting sub-10ms edge threat-intel caching, a searchable historical observatory, dynamic README SVG badges, and encrypted artifact storage, [`cloudflare-companion/`](../../cloudflare-companion/README.md) deploys on Cloudflare Workers (`D1` + private `R2` + Cron Triggers):

- **Live Multi-Page Observatory & All-Time Historical Findings Explorer (`1999–2026`, `428,094` Entries):** https://deltat.dev ([Overview](https://deltat.dev/) · [Live Triage](https://deltat.dev/triage) · [428k Ledger](https://deltat.dev/ledger) · [API & Docs](https://deltat.dev/docs))
  - Sub-5ms SQLite `FTS5` search across **Hall of Infamy (`43`)**, **current-snapshot threat-intel-assisted ledger groupings** of **Silent Killers (`551` `CVSS < 7.0` KEVs)** and **Paper Tigers (`8,146` `CVSS >= 9.0` low-EPSS `TRACK` findings)** (reflecting current CISA KEV / FIRST EPSS feeds rather than absolute proofs of non-exploitation or zero-intel prospective predictions), **Ransomware KEVs**, and **`254` Bugcrowd VRT** classes across `Prod (MT:4)` vs. `Federal HVA / Legacy (MT:2)`.
  - Strict cross-runtime Edge API (`/api/v1/assess`, GET or POST JSON): enforces exact Python CVSS v3.0/v3.1/v4.0 validation, strict HTTP `400` enum/boolean/conflict validation (including `contact_observed` & `clock_origin`), bounded streaming JSON body limits (`HTTP 413`), and conservative unknown-is-not-verified GitHub repository telemetry.
- **Opt-In 1-Round-Trip Intel Mirror:** `delta-t assess --repo owner/repo --cve CVE-2025-29927 --intel-mirror https://deltat.dev`
- **Dynamic SVG Tempo Badges:** `https://deltat.dev/badge/<owner>/<repo>/<CVE>.svg`
- **Private Encrypted R2 Vault (`/api/v1/vault/*`):** Public `r2.dev` disabled; protected by constant-time Web Crypto SHA-256 `timingSafeEqual` Bearer authentication.

<p align="center">
  <img src="https://raw.githubusercontent.com/ThatRetiredDude/delta-t/main/assets/delta-t-ledger.png" alt="deltat.dev live 428k historical findings ledger explorer" width="900">
</p>
