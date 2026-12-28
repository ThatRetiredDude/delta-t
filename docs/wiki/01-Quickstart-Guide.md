# 01 — Quickstart Guide (5 Minutes to First Triage)

[← 00 — Operational Doctrine](00-Doctrine-Assumptions-and-OODA-Clock.md) · [Back to Wiki Home](Home.md) · [Next: Math & CARVER-V Engine →](02-Math-and-CARVER-V-Engine.md)

## Table of Contents
- [1.1 Installation & Zero-Dependency Guarantee](#11-installation--zero-dependency-guarantee)
- [1.2 Live CVE / GHSA Point-and-Shoot Assessment](#12-live-cve--ghsa-point-and-shoot-assessment)
- [1.3 Bugcrowd VRT & Raw CWE + CVSS Triage (0-Day / Pentest Mode)](#13-bugcrowd-vrt--raw-cwe--cvss-triage-0-day--pentest-mode)
- [1.4 Air-Gapped / Classified Enclave Mode (`--offline`)](#14-air-gapped--classified-enclave-mode---offline)
- [1.5 Drop-In Standalone `/MT` CVSS Overlay (`--mt-only`)](#15-drop-in-standalone-mt-cvss-overlay---mt-only)
- [1.6 Multi-Scanner Batch Triage (`delta-t batch`)](#16-multi-scanner-batch-triage-delta-t-batch)
- [1.7 3-Command Fusion Center Setup (`ingest` → `fuse` → `ledger`)](#17-3-command-fusion-center-setup-ingest--fuse--ledger)
- [1.8 Output Formats (`text`, `json`, `sarif`, `markdown`)](#18-output-formats-text-json-sarif-markdown)

---

## 1.1 Installation & Zero-Dependency Guarantee

`delta-t` requires **only Python `>= 3.10`** (`pyproject.toml` declares `dependencies = []`). No `pip` dependency tree, compiled C extensions, or third-party SDKs are installed — one universal `py3-none-any.whl` runs identically on **macOS, Linux, and Windows**.

**macOS & Linux (Homebrew — Recommended):**
```bash
brew install ThatRetiredDude/tap/delta-t
delta-t --version
```

**macOS, Linux & Windows (`uv` / `pipx` / `pip` from GitHub Release — no `git` required):**
```bash
# Isolated install with uv (creates native `delta-t` / `delta-t.exe` shim):
uv tool install https://github.com/ThatRetiredDude/delta-t/releases/download/v0.4.4/delta_t-0.4.4-py3-none-any.whl

# Or with pipx:
pipx install https://github.com/ThatRetiredDude/delta-t/releases/download/v0.4.4/delta_t-0.4.4-py3-none-any.whl

# Or directly with pip:
python -m pip install https://github.com/ThatRetiredDude/delta-t/releases/download/v0.4.4/delta_t-0.4.4-py3-none-any.whl
```

**From Source (Contributors / `dev` Branch):**
```bash
git clone https://github.com/ThatRetiredDude/delta-t.git
cd delta-t
python -m pip install -e .
delta-t --version
```

> [!TIP]
> You can also run `delta-t` directly from a source checkout without installing:
> `PYTHONPATH=src python3 -m delta_t.cli --help`
> Both `delta-t` and the legacy `carver-v` CLI entrypoints are installed and accept identical flags.

---

## 1.2 Live CVE / GHSA Point-and-Shoot Assessment

Pass `--repo` (a GitHub `owner/repo`, HTTPS GitHub URL, or local directory path) and `--cve` or `--ghsa`. `delta-t` automatically fetches CVSS vectors, CWEs, live **FIRST.org EPSS** probability/percentile, **CISA KEV** status (including ransomware campaign flags), PoC references, package registry download velocity (PyPI, npm, crates.io), and repository guardrail telemetry:

```bash
delta-t assess \
  --repo apache/logging-log4j2 \
  --cve CVE-2021-44228 \
  --exposure internet \
  --mission-tier hvasset
```

What you get back immediately:
- **$\Delta t = \tau_A - \tau_D$** signed clock margin (e.g. `+15m` or `-44h`) + deterministic `tempo_band` sensitivity band (`T_A` vs. `MT`)
- **$\rho = \tau_A / \tau_D$** OODA dominance ratio (`INSIDE`, `CONTESTED`, or `BEHIND`)
- **Full `CARVER-V/MT` vector** (`CARVER-V:1.0/C:5/A:5/R:5/V:5/E:5/Rz:5/MT:4`) + canonical 5-tier `mt_evidence_level` (`static`, `configured`, `tested`, `operational-measured`, `effectiveness-verified`) and explicit `evidence_provenance` (`static_analysis` vs. `operator_asserted`)
- **Operational $t_0$ Clock-Start & Contact Escalation:** Optional `--clock-origin` and `--contact-observed` (forcing `Exploitation = active` via `operator_contact_observed` and collapsing $\tau_A$ even on blocked/unsuccessful exploit attempts; see [Chapter 00](00-Doctrine-Assumptions-and-OODA-Clock.md))
- **Authentic Vendored SSVC Decision** (`coordinator`: `TRACK`/`TRACK*`/`ATTEND`/`ACT`; `deployer`: `DEFER`/`SCHEDULED`/`OUT-OF-CYCLE`/`IMMEDIATE` with optional `--mission-impact`, `--safety-impact`, `--ssvc-exposure`, and `--strict-ssvc`, plus per-factor `input_provenance` and role-neutral `ssvc_decision`)
- **Explicit Org Calibration (`--config`):** Optional `.delta-t.toml` overrides (such as `--tau-d-minutes`, `--mt-evidence-ref`, and `--eta`) apply **only** when passed explicitly via `--config <path>` — never auto-loaded from untrusted scanned repos!
- **Recommended 80% Containment Guardrail** matched to the CWE and verified repo primitives
- **Line-by-Line Audit Trail** showing every deterministic rule ID that fired

<p align="center">
  <img src="https://raw.githubusercontent.com/ThatRetiredDude/delta-t/main/assets/delta-t-demo.png" alt="delta-t live terminal assessment on apache/logging-log4j2 CVE-2021-44228" width="900">
</p>

---

## 1.3 Bugcrowd VRT & Raw CWE + CVSS Triage (0-Day / Pentest Mode)

Before a CVE even exists, third-party bug-bounty triagers and AppSec engineers can score brand-new submissions using **CVSS v4.0 / v3.1 / v3.0** vectors, numeric **CVSS Base Scores (`CBS`)**, and/or **Bugcrowd VRT** IDs (`32` built-in CLI presets: `P1`–`P5` tiers plus `27` specific classes/aliases like `idor`, `sqli`, `ssrf`, `rce`, `cswsh`, `open_redirect`):

```bash
# Score a pre-CVE pentest or bug-bounty finding with CVSS v4.0 + CWE:
delta-t assess \
  --repo . \
  --cwe CWE-918,CWE-200 \
  --cvss "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N" \
  --exposure internet \
  --mission-tier prod \
  --poc \
  --offline

# Or score directly from a Bugcrowd VRT alias or P1..P5 priority:
delta-t assess \
  --repo . \
  --vrt idor \
  --exposure auth-internet \
  --mission-tier prod \
  --data secrets-pii \
  --offline
```

---

## 1.4 Air-Gapped / Classified Enclave Mode (`--offline`)

Passing `--offline` guarantees **zero outbound network sockets** (`urllib.request` is completely disabled). Pair `--offline` with `--path` (for monorepo service scoping) and an optional local mirror of CISA's `known_exploited_vulnerabilities.json` via `--kev-file`:

```bash
delta-t assess \
  --repo /srv/src/enterprise-monorepo \
  --path services/payments-gateway \
  --cwe CWE-89 \
  --cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" \
  --mission-tier hvasset \
  --data secrets-pii \
  --kev-file /opt/threat-feeds/known_exploited_vulnerabilities.json \
  --offline
```

---

## 1.5 Drop-In Standalone `/MT` CVSS Overlay (`--mt-only`)

If your organization is contractually locked into CVSS + EPSS, use `delta-t` solely to compute the target repository's **Mitigation Tempo (`/MT:1–5`)** and $\Delta t$ margin without replacing existing CVSS tooling:

```bash
# Full CVSS vector -> emits CVSS:3.1/.../MT:4
delta-t assess \
  --repo . \
  --cwe CWE-78 \
  --cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" \
  --mt-only

# Numeric-only CVSS Base Score -> emits CBS:8.8/MT:5 (never fabricates unknown CIA metrics!)
delta-t assess \
  --repo . \
  --cwe CWE-89 \
  --cvss 8.8 \
  --mt-overlay-mode hybrid \
  --mt-only \
  --offline
```

<p align="center">
  <img src="https://raw.githubusercontent.com/ThatRetiredDude/delta-t/main/assets/delta-t-mt-only.png" alt="delta-t standalone MT overlay with numeric CBS" width="900">
</p>

---

## 1.6 Multi-Scanner Batch Triage (`delta-t batch`)

Feed an entire **Trivy**, **Grype**, **OSV-Scanner**, **GitHub Dependabot**, **`pip-audit`**, **SARIF v2.1.0**, **CycloneDX JSON SBOM**, **SPDX JSON SBOM**, **JSONL**, or plain **CVE list** file into `delta-t batch`. It inspects the codebase once, prunes `devDependencies` and unimported libraries (`A-DEV-DEP-ONLY`, `A-PKG-UNIMPORTED`), batch-fetches EPSS & KEV, exports optional **OpenVEX v0.2.0 (`--vex-out`)** + **executive HTML (`--html-out`)**, and ranks findings warfighter-first:

```bash
delta-t batch \
  --repo . \
  --from trivy-report.json \
  --exposure internet \
  --mission-tier prod \
  --ssvc-role deployer \
  --sarif-out delta-t-batch.sarif \
  --vex-out delta-t.vex.json \
  --html-out delta-t-batch.html \
  --fail-on IMMEDIATE \
  --fail-on-tempo BEHIND
```

---

## 1.7 3-Command Fusion Center Setup (`ingest` → `fuse` → `ledger`)

Collect individual submissions locally in SQLite and automatically catch multi-finding exploit chains using your own LLM API key (or local Ollama):

```bash
# 1. Configure your BYO-API key in .env (or skip — delta-t will prompt you in the terminal!):
cp .env.example .env

# 2. Ingest findings (auto-runs LLM-gated chain fusion every --fuse-every N submissions):
delta-t ingest \
  --repo . \
  --company acme \
  --app checkout \
  --surface /v1/webhook/preview \
  --id SUB-01 \
  --cwe CWE-918 \
  --cvss "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:L/SI:N/SA:N" \
  --fuse-every 2 \
  --offline

delta-t ingest \
  --repo . \
  --company acme \
  --app checkout \
  --surface /v1/http/client \
  --id SUB-02 \
  --cwe CWE-522 \
  --cvss "CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:H/VI:N/VA:N/SC:L/SI:N/SA:N" \
  --fuse-every 2 \
  --report-dir ./reports \
  --offline

# 3. Inspect stored submissions, v1 -> v2 diffs, and verified chains:
delta-t ledger --company acme
```

---

## 1.8 Output Formats (`text`, `json`, `sarif`, `markdown`)

Every assessment command supports structured machine and human outputs:

```bash
delta-t assess --repo . --cwe CWE-89 --cvss 8.8 --offline --format text      # Rich terminal report
delta-t assess --repo . --cwe CWE-89 --cvss 8.8 --offline --json             # Validated against schemas/carver-v-1.0.schema.json
delta-t assess --repo . --cwe CWE-89 --cvss 8.8 --offline --format markdown  # Ready for PR comments / advisories
delta-t assess --repo . --cwe CWE-89 --cvss 8.8 --offline --format sarif     # SARIF v2.1.0 for GitHub Code Scanning
```
