# Security Policy

## Supported Versions

`Δt (delta-t)` is currently in active pre-beta (`0.4.x`). Security fixes are applied to the latest release on `main`:

| Version | Supported |
| :--- | :---: |
| `0.4.x` (`main`) | ✅ |
| `< 0.4.0` | ❌ |

---

## Reporting a Vulnerability (Private Vulnerability Reporting)

**Please DO NOT report security vulnerabilities through public GitHub Issues, Discussions, or Pull Requests.**

Use **GitHub Private Vulnerability Reporting** so we can coordinate a fix and issue a GitHub Security Advisory (`GHSA` / `CVE`) privately:

👉 **[Report a vulnerability privately on GitHub](https://github.com/ThatRetiredDude/delta-t/security/advisories/new)**

### What to Include
To help us reproduce and triage rapidly, please include:
1. **Affected Component & Scope:**
   - Core Python runtime / CLI (`src/delta_t/*` — e.g., AST inspector, symlink/path confinement, SARIF/batch parser, SQLite Fusion Center, or prompt-injection boundary in `verify_chain_with_llm`)
   - GitHub Action (`action.yml` — e.g., untrusted input/expression handling)
   - Optional Cloudflare Edge Companion (`cloudflare-companion/*` — e.g., Worker API endpoints, D1 query parameterization, or R2 Vault auth)
2. **Minimal Reproducer / Proof of Concept (PoC):** Exact CLI command, malformed vector/report payload, or repository fixture demonstrating the issue.
3. **Suggested `CWE` & `CVSS v4.0` Vector (Preferred — `CVSS v3.1` or Bugcrowd `VRT` Accepted as Fallback):**
   - **Preferred:** `CVSS:4.0/...` (including `AT`, `VC/VI/VA`, `SC/SI/SA`, `UI:N/P/A`, and optional `AU`/`R`/`RE` supplementals) + leaf `CWE` ID(s), which feed directly into `delta-t`'s `CARVER-V/MT` axes and Fusion Center precondition-collapse checks (`AT:P → AT:N`).
   - **Accepted Fallbacks:** `CVSS:3.1/...` or Bugcrowd `VRT` (`P1–P5` / VRT ID). We dogfood `delta-t` on every incoming report (`Δt`, `CARVER-V/MT`, `CISA SSVC`, and multi-finding chain checks).

---

## Response & Remediation Tempo Targets

We eat our own OODA-loop dogfood:

| Milestone | Target SLA |
| :--- | :--- |
| **Initial Acknowledgment** | Within **48 hours** |
| **Triage, Reproduction & `Δt / SSVC` Classification** | Within **5 business days** |
| **80% Containment Guardrail / Hotfix (`ACT` / `ATTEND`)** | **24 – 72 hours** from confirmation |
| **Standard Patch & Coordinated `GHSA` Advisory (`TRACK*` / `TRACK`)** | Within **14 – 30 days** |

---

## Scope & Safe Harbor

### In Scope
- Command/code injection, path traversal, or symlink escape (`--path`, `--from`, `--from-advisory`, `--sarif-out`, `--report-dir`)
- GitHub Action (`action.yml`) shell/script injection or token exposure
- Bypass of `--offline` air-gapped zero-network guarantees or unprompted outbound telemetry
- Bypass of anti-gaming invariants that allows untrusted target repositories or prompt-injected advisories to spoof arbitrary `v2` chain escalations or leak local `.env` secrets
- Authentication bypass, SQL injection, or unauthorized R2 bucket access on the live Cloudflare Companion (`deltat.dev`)

### Out of Scope
- Denial-of-service / volumetric rate-limit flooding against the public Cloudflare Observatory (`deltat.dev`)
- Disagreements over heuristic CWE/CVSS prior calibration that do not violate a documented mathematical or anti-gaming invariant in [`SPEC.md`](SPEC.md) (open a standard GitHub Issue for calibration proposals)
- DNS rebinding against operator-supplied local CLI URLs (`--llm-url`, `--intel-mirror`, `--webhook`). `delta-t` enforces `http(s)`-only schemes, blocks cloud metadata/link-local/unspecified literal IPs and IDNA bypasses, and blocks cross-origin credential redirects, but is designed as a local CLI tool rather than a multi-tenant SSRF proxy; wrappers exposing CLI flags to untrusted users should enforce egress DNS/IP filtering at the host network boundary.

### Safe Harbor
Good-faith security research conducted in compliance with this policy—avoiding privacy violations, service disruption, or access to third-party data—is authorized. Researchers who responsibly disclose valid findings will receive full credit in the published GitHub Security Advisory (`GHSA`) and release notes unless anonymity is requested.

---

## Outbound Network Egress & Privacy Matrix

`delta-t` is **local-first with zero default phone-home**. No outbound request is ever sent to `deltat.dev` or any LLM provider unless the operator explicitly opts in via CLI flags or environment configuration. Every outbound socket is completely disabled when `--offline` is passed.

| Mode / Flag | Trigger | Exact Destination & HTTP Method | Exact Data Transmitted | Explicitly NEVER Transmitted |
| :--- | :--- | :--- | :--- | :--- |
| **`--offline`** | Opt-in flag (air-gapped enclaves) | **None** (`0` sockets opened) | Nothing (reads only local repo, local SQLite DB, and optional `--kev-file`) | Everything |
| **Default Online Assessment** (`assess`, `batch`, `ingest`) | Omitting `--offline` | `GET` to public NVD v2, GitHub Advisories/API (when `--repo owner/repo`), FIRST.org EPSS (`api.first.org`), CISA KEV catalog, and PyPI/npm/crates.io package metadata | CVE/GHSA ID, public `owner/repo` slug (only when passed as a remote GitHub repo), public package name, `User-Agent` (and optional `GITHUB_TOKEN` only to `api.github.com`, never forwarded across redirects) | Local directory paths, private repository source code, `.env` secrets, scanner finding titles/summaries |
| **`--intel-mirror <URL>`** | Opt-in flag (e.g., `https://deltat.dev` or self-hosted D1 mirror) | `GET <URL>/api/v1/intel/<CVE_or_GHSA>` (single) or `POST <URL>/api/v1/intel/batch` (`{"cves": [...]}` in chunks of 200) | Public CVE / GHSA identifiers only | Repository name/path, source code, finding narratives, credentials, IP-linked user tokens |
| **`--telemetry`** | Opt-in flag (requires omitting `--offline`; disabled by default) | `POST <mirror_or_deltat.dev>/api/v1/telemetry` | **Exactly 9 anonymous scalar fields:** `cwe_id`, `cvss_version`, `cvss_base`, `mt_score`, `ooda_status`, `delta_t_minutes`, `rho`, `carver_raw`, `ssvc_decision` | Repository name, file paths, CVE/GHSA IDs, organization/app names, source code, IP-bound account IDs, PII |
| **`delta-t fuse` (BYO-LLM Verifier)** | Opt-in subcommand (or `--auto-fuse` threshold when API key configured) | `POST` to operator-configured LLM endpoint (`--llm-url` / `DELTA_T_LLM_URL` or selected provider API); 3xx redirects strictly blocked (`_NoRedirectHandler`) | Nonce-delimited Pass-1 candidate finding pairs (`title`, `summary`, `cwe`, `cvss`, `surface`, `scope_value`, `candidate_rule`) with control chars stripped; API key in provider auth header | Unrelated repo source files, unrelated SQLite submissions, raw `.env` file contents |
| **`--webhook <URL>`** (`fuse` escalation) | Opt-in flag (fires **only** on LLM-verified `v1 → v2+` escalation) | `POST <URL>` (3xx redirects blocked) | Sanitized escalation summary (`company`, `app`, `repo`, `surface`, `submission_id`, `v1 → v2` SSVC/Δt delta, `shared_mechanism`) | Raw source code, `.env` credentials, unverified candidate chains |
