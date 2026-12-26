# Security Policy

## Supported Versions

`Δt (delta-t)` is currently in active pre-beta (`0.3.x`). Security fixes are applied to the latest release on `main`:

| Version | Supported |
| :--- | :---: |
| `0.3.x` (`main`) | ✅ |
| `< 0.3.0` | ❌ |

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
