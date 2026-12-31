# Δt (`delta-t`) — Defender vs. Attacker Time Margin
**Bridging the gap between two very different kinds of assholes: legacy compliance triage and warfighter tempo.**

> **Can your 80% containment guardrail land *before* an automated adversary exploits the bug?**
> **Target-centric `CARVER-V` vulnerability triage, standalone `MT` (Mitigation Tempo) CVSS overlay, and vendored CISA/CERT/CC SSVC scoring — pure zero-dependency Python stdlib.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Status: Pre-Beta 0.4.5](https://img.shields.io/badge/Status-Pre--Beta%200.4.5-orange.svg)](SPEC.md)
[![Wiki & Operator Manual](https://img.shields.io/badge/Docs-Comprehensive_Wiki-10b981.svg)](https://github.com/ThatRetiredDude/delta-t/wiki)
[![Live Ledger: 428k CVEs & VRTs](https://img.shields.io/badge/deltat.dev-428%2C094_Scored-0ea5e9.svg)](https://deltat.dev)

<p align="center">
  <img src="assets/delta-t-social-preview.png" alt="Δt — Defender Tempo vs. Adversary Exploit Velocity" width="840">
</p>

## Table of Contents
- [What Δt Is, What It Is Not & Core Assumptions](#what-δt-is-what-it-is-not--core-assumptions)
- [Core Time-Margin Math ($\Delta t, \rho, \lambda$)](#core-time-margin-math)
- [Two Ways to Adopt (`/MT` Overlay vs. `CARVER-V`)](#two-ways-to-adopt-trojan-horse-modularity)
- [Key Capabilities](#key-capabilities)
- [Known Limitations](#known-limitations)
- [CLI Subcommands & Exit Codes](#cli-subcommands--exit-codes)
- [Quickstart & Operating Modes (`1–7`)](#quickstart-zero-external-dependencies--pure-python-310)
  - [6. Local-First Δt Fusion Center (`.env`, BYO-API Styles, DeepSeek & Effort Levels)](#6-local-first-δt-fusion-center-exploit-chain-discovery-byo-api-verifier--v2-escalation-alerts)
  - [7. Optional Cloudflare Edge Companion & `428,094`-Entry Historical Explorer](#7-optional-cloudflare-edge-companion-httpsdeltatdev--multi-page-observatory-d1--private-r2-vault)
- [Documentation & Standards](#documentation--standards)

---

## What Δt Is, What It Is Not & Core Assumptions

`Δt` (`delta-t`) is a **loose operational framework and proof of concept** adapted from U.S. military planning, execution, targeting doctrine (CARVER), and Boyd's OODA loop theory — built to speed up defensive response to digital threats rather than hide known vulnerabilities behind compliance triage queues. **Use all of it, part of it, or none of it** — adopt `/MT` alone, use the vendored SSVC trees alone, override the time anchors with your own measured latency, or keep only the mental model.

- **What it is not:** Not a crystal ball, not a replacement for security engineering or incident response, and never permission to sit on an exposed flaw just because a score is low.
- **Core Intelligence Assumptions ([`DOCTRINE.md`](DOCTRINE.md)):** Absence of KEV/EPSS evidence is not evidence of absence; unknown to you does not mean undiscovered; adversaries stockpile exploits so they don't get "burned"; a "minor" bug may already be chained with another vulnerability; an 80% containment maneuver now beats a 100% patch too late; and static files on disk are not combat readiness.
- **When the OODA Clock Actually Starts ($t_0$) & "Unsuccessful Attack = Contact":** The adversary's clock does not wait for NVD publication. Under `Δt` doctrine, even a **blocked or unsuccessful exploit attempt** seen in your WAF/IDS/logs is *contact* — proving weaponization and targeting are already complete. Pass `--contact-observed` (and/or `--clock-origin defect-introduction|private-discovery|public-disclosure|contact-observed`) to force `Exploitation = active` (`operator_contact_observed`) and collapse $\tau_A$ immediately without waiting for CISA KEV. See [`DOCTRINE.md`](DOCTRINE.md) for the full 4-stage $t_0$ table.

---

## Core Time-Margin Math

$$\Delta t = \tau_A - \tau_D \qquad \rho = \frac{\tau_A}{\tau_D}$$

* **$\tau_D$** — **Defender Time Constant** (minutes to deploy an $\eta = 80$% containment guardrail, inferred from verified CI tests, WAF/gateway/feature-flag primitives, and CWE feasibility → **`MT:1–5`**).
* **$\tau_A$** — **Adversary Time Constant** (minutes to discover, weaponize, and reach the flaw, derived via **CARVER-V** + live **CISA KEV / FIRST EPSS / PoC** telemetry).
* **$\rho \ge 1.5\times$ (`INSIDE`):** Defender operates **inside** the adversary's OODA loop.
* **$0.67\times \le \rho < 1.5\times$ (`CONTESTED`):** Tempo parity — deploy the 80% containment guardrail immediately before adversary weaponization pulls ahead.
* **$\rho < 0.67\times$ (`BEHIND`):** Adversary operates **inside** the defender's loop — human 14-day patch queues will be overrun.
* When live **EPSS** is present, `delta-t` computes the constant-hazard rate $\lambda_{\text{day}} = -\ln(1-\text{EPSS})/30\text{d}$ (`lambda_per_day`, conservative upper bound for air-gapped assets) and models the 14-day **exploitation-activity exposure** drop (EPSS population prior, not asset-specific breach probability) of shipping an assumed 80% guardrail at $\tau_D$ vs. waiting for a 100% patch.

---

<p align="center">
  <img src="assets/delta-t-demo.png" alt="delta-t live terminal assessment" width="900">
</p>

---

## Two Ways to Adopt (Trojan-Horse Modularity)

### Mode 1: Drop-In `MT` Overlay on Existing CVSS / EPSS / SSVC
Keep CVSS in your compliance pipeline — just append **`/MT:<1-5>`**:

```text
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MT:5
CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y/MT:5
CBS:8.8/MT:4   # Numeric-only CVSS Base Score (never fabricates a CVSS version!)
```

| `MT` | Tempo Tier | $\tau_D$ (80% Guardrail) | Typical Mechanism |
| :---: | :--- | :---: | :--- |
| **`MT:5`** | **Autonomous** | **`< 15 min`** | Verified WAF/gateway rule, feature-flag kill switch, IAM clamp, or automated secret rotation |
| **`MT:4`** | **Rapid** | **`< 4 hours`** | Verified CI test suite + canary hotfix rollout |
| **`MT:3`** | **Standard** | **`24 – 72 hours`** | Human code review & scheduled engineering release |
| **`MT:2`** | **Heavy** | **`1 – 2 weeks`** | Multi-service dependency bump or coordinated schema migration |
| **`MT:1`** | **Architectural** | **`> 30 days`** | Protocol, firmware, or hardware redesign |

### Mode 2: Full `CARVER-V/MT` + `Δt` Automated Target Matrix
Point `delta-t` at any GitHub repository (`owner/repo`, URL, or local checkout, with `--path` for monorepos) + a `--cve` / `--ghsa` (or explicit `--cwe` + `--cvss`). Under the hood, **CARVER-V** adapts the U.S. Special Operations / DHS **CARVER** matrix into a deterministic, auditable 6-axis operational vector mapped cleanly to two vendored, cell-for-cell verified SSVC trees: the 36-row **CISA SSVC Coordinator/Federal Decision Tree** (`--ssvc-role coordinator`) and the 72-row **CERT/CC Deployer Patch Application Priority Tree** (`--ssvc-role deployer`, paired with the 16-row Human Impact composite):

```text
CARVER-V:1.0/C:5/A:5/R:5/V:5/E:5/Rz:5/MT:5   [30/30 -> CISA SSVC: ACT | Δt=+15m | ρ=2.00x INSIDE]
```

| Axis | Name | Scored `1–5` (Line-by-Line Auditable & Anti-Gaming) |
| :---: | :--- | :--- |
| **`C`** | **Criticality** | Federal HVA / mission tier, word-boundary + symbol-verified crown jewels (`auth`, `kms`, `billing`, `iam`, `pii`), safety impact, and library registry adoption (never meme stars). |
| **`A`** | **Accessibility** | Exact CVSS v3.0/v3.1/v4.0 Attack Vector, PR, UI (`R`/`P`/`A`), and network exposure (`AV:L`/`AV:P` can never be falsely promoted to remote `A=5`). |
| **`R`** | **Recuperability** | Irreversibility of compromise (`5` = burned signing keys / PII exfil; `1` = stateless restart), honoring CVSS v4.0 native `R:A/U/I` and preserving Availability-only DoS under numeric `CBS`. |
| **`V`** | **Vulnerability** | CWE weaponization velocity, CVSS `AC`/`AT`/`AU`/`E`, live **CISA KEV**, **FIRST EPSS** (both high amplification and `< 1%` dampening), and PoC evidence. |
| **`E`** | **Effect** | Archetype-aware blast radius: Federal HVA & data classification for **services**, PyPI/npm/crates.io 30d download velocity + clones/forks for **libraries**, and cross-boundary scope change. |
| **`Rz`** | **Recognizability** | Machine-speed scanner/LLM discoverability, visibility-aware (`unknown` for offline local checkouts rather than falsely `"public"`), plus threat-feed fingerprinting. |
| **`MT`** | **Mitigation Tempo** | Verified CI test runners, AST-verified test suites, CWE-compatible guardrail primitives (WAF/Ingress/Feature Flags/IAM/Middleware), and release warmth. |

---

## Key Capabilities

- **Local-First Δt Fusion Center (`delta-t ingest`, `delta-t fuse`, `delta-t ledger`):** Organizes incoming bug-bounty, AppSec, or full scanner reports (`--from-scanner`) in local SQLite by **`company → app → repo → surface`**, auto-triggers **LLM-Gated Exploit-Chain Fusion** every `N` submissions (`Step 1`: `$0` anti-gaming CWE/CVSS math prefilter; `Step 2`: **mandatory** BYO-API LLM handoff proof loaded from `.env` or prompted interactively in the terminal; `Step 3`: deterministic CVSS v4.0 + `CARVER-V` math re-scoring), rewrites affected reports from **`v1 → v2`** with immutable audit-trail diffs, exports self-contained dark-mode **Executive HTML Dossiers (`--export-html`)** with inline SVG `Δt` scatter plots, and triggers a **bold red escalation alert** only on LLM-verified escalations.
- **Native Multi-Scanner, SBOM & OpenVEX Triage (`delta-t batch --from ...`):** Auto-detects **Trivy, Grype, OSV-Scanner, GitHub Dependabot, `pip-audit`, SARIF v2.1.0, CycloneDX & SPDX SBOMs, and JSONL/CVE lists** — scans the repo once (including monorepo workspaces: `pnpm-workspace.yaml`, `package.json`, `Cargo.toml`, `go.work`), batch-queries FIRST.org EPSS + CISA KEV, collapses low-EPSS/unreachable noise, exports **OpenVEX v0.2.0 (`--vex-out`)** (`not_affected` for pruned deps) + **HTML reports (`--html-out`)**, and ranks findings operationally.
- **Vendored SSVC Decision Trees + Dependency Reachability Pruning:** Cross-checks manifests and live AST imports so `devDependencies` / test-only / unimported packages get deterministically pruned (`A-DEV-DEP-ONLY`, `A-PKG-UNIMPORTED`), dampens sample/cookbook repos (`C-SAMPLE-REPO-DAMPEN`), and implements exact cell-for-cell parity against both vendored trees (`36/36` CISA Coordinator v2.0.3 + `72/72` CERT/CC Deployer v1.0.0 with the `16/16` Human Impact composite).
- **2D Policy Gates (`--fail-on` + `--fail-on-tempo`), Operational Contact/Clock-Start (`--contact-observed`, `--clock-origin`), 5-Tier `mt_evidence_level` (`evidence_provenance`) & Explicit Org Calibration (`--config` / `--tau-d-minutes`):** Exposes deterministic telemetry-completeness sensitivity bands (`tempo_band_human`), operational $t_0$ clock-start tracking (`--clock-origin`) and immediate contact escalation (`--contact-observed` — forcing `V=5`, `Rz=5`, SSVC `Exploitation = active` via `operator_contact_observed`, and $\tau_A$ collapse even on blocked/unsuccessful attempts without waiting for CISA KEV), canonical 5-tier mitigation evidence (`static` | `configured` | `tested` | `operational-measured` | `effectiveness-verified`, backed by `--mt-evidence-ref` and `--eta`) paired with explicit **`evidence_provenance`** (`static_analysis` for `static`; **`operator_asserted`** for all higher tiers, which are operator declarations not independently verified by `delta-t`), explicit opt-in org calibration via descriptor-safe `--config <path>` (never auto-loaded from untrusted scanned repos) or `--tau-d-minutes`, Deployer `--mission-impact` and `--strict-ssvc` guardrails with per-factor `input_provenance` and role-neutral `ssvc_decision`, CISA KEV ransomware 15m velocity floors, and a secondary `readiness_advisory` when a reachable `MT:1–2` repo is `SSVC: TRACK` today but structurally `BEHIND` (`ρ <= 0.25x`) once a PoC drops. By default, `--fail-on-tempo` caps static-only repo evidence (`evidence_level == "static"`) at **`MT:3` (`48h` / `2,880m`)** so unverified repo files cannot bypass CI tempo gates unless explicitly opted in (`--allow-static-tempo-gate`) or operator-confirmed (`--waf` / `--tau-d-minutes` / `--config`).
- **207-CWE Catalog + 32 Built-In Bugcrowd VRT CLI Presets (`--vrt P1..P5 | idor | sqli | ...`):** Ships `207` hand-authored CWE profiles and `32 built-in CLI` Bugcrowd VRT presets (`27 classes + 5 priority tiers`). Evaluated across `451,790` 2017–2026 census runs (`339,423` unique CVEs, `0` parser crashes), `428,094` 1999–2026 historical ledger entries (`856,188` dual-posture runs including `254` Bugcrowd VRT taxonomy leaves), and a `192,879`-CVE `2024-01-01` retrospective time-cohort evaluation (`475` strictly post-publication KEVs, `30d`/`90d`/`180d` right-censoring-free horizons, CVSS `E:*` stripped, tie-aware expected metrics) — see [`benchmarks/README.md`](benchmarks/README.md) for full ablated vs. with-intel results and corpus reconciliation.
- **Exact FIRST.org CVSS v4.0 MacroVector Engine (`EQ1–EQ6`)** + exact CVSS v3.0/v3.1 scoring, **SARIF v2.1.0** (`--format sarif` / `--sarif-out`), and reusable **GitHub Action (`action.yml`)** — 100% zero external dependencies.

## Known Limitations

- **Ordinal Clock Anchors, Not Stopwatch Predictions:** `τ_D` (`MT:1–5`) and `τ_A` (`18` discrete states / `86` discrete `Δt` margins with threat-intel caps) are hand-authored ordinal operational anchors rendered in minutes — not empirically fitted time-to-exploit distributions (confirmed by our `1,867`-KEV empirical feasibility study in [`benchmarks/README.md`](benchmarks/README.md)). Teams with measured deployment latency can replace default `τ_D` anchors via `--tau-d-minutes` or an explicit `--config <path>` `.delta-t.toml` file (never auto-loaded from untrusted scanned repos), and every assessment reports canonical `mt_evidence_level` alongside `T_A` vs. `MT`.
- **Static Inspection ≠ Proven Production Containment (and Operator-Asserted Evidence Tiers):** Detecting a WAF, CI test suite, or feature flag in source/config verifies that a primitive exists, not that it achieves 80% containment in production on the specific vulnerable code path. Higher `mt_evidence_level` tiers (`configured`, `tested`, `operational-measured`, `effectiveness-verified`) carry `evidence_provenance = "operator_asserted"` — they reflect operator-supplied declarations (`--waf`, `--tau-d-minutes`, `--config`, `--mt-evidence-ref`, `--eta`) rather than independent runtime verification by `delta-t`. Accordingly, `--fail-on-tempo` enforces a default **`MT:3` (`48h`)** safety floor on static-only repo evidence unless explicitly opted in (`--allow-static-tempo-gate`) or operator-confirmed (`--waf` / `--tau-d-minutes` / `--config`).
- **Threat-Intel Dependence:** Without live threat intelligence (`KEV`, `EPSS`, `PoC`) or target-specific repo/mission differentiation, structural `CARVER-V` alone does not beat raw `CVSS` at prospectively forecasting future KEV additions (see `benchmarks/README.md` §3).
- **CWE-Prior Dominance & Population EPSS Priors:** Four CARVER-V axes (`R`, `V`, `E`, `Rz`) initialize from the 207-CWE table before CVSS/context overrides, and EPSS-derived 14-day figures represent a constant-hazard population-level exploitation-activity prior rather than an asset-specific breach probability.
- **Pre-Beta & Advisory LLM Chains:** Fusion Center `v1 → v2` rewrites fail closed on parse/confidence ambiguity, but LLM-verified exploit chains remain high-signal advisories requiring human confirmation before emergency isolation.

---

## CLI Subcommands & Exit Codes

| Command | Purpose | Policy Exit Codes |
| :--- | :--- | :--- |
| `delta-t assess` | Assess a single CVE, GHSA, CWE+CVSS, or Bugcrowd VRT against a repo/subpath (`text`, `json`, `sarif`, `markdown`, `--mt-only`, `--ssvc-role`, `--vex-out`) | `0` ok · `1` input error · `2` `--fail-on` / `--fail-on-tempo` breached |
| `delta-t batch` | Ingest Trivy, Grype, OSV-Scanner, Dependabot, `pip-audit`, SARIF, CycloneDX/SPDX SBOMs, or CVE lists; emit SARIF, OpenVEX (`--vex-out`), or HTML (`--html-out`) | `0` ok · `1` input error · `2` `--fail-on` / `--fail-on-tempo` breached |
| `delta-t manual` | Directly evaluate an explicit 7-axis `CARVER-V` + `MT` vector (`1–5` per axis) | `0` ok · `1` input error |
| `delta-t ingest` | Persist single findings, Markdown advisories (`--from-advisory`), or full scanner reports (`--from-scanner`) into local SQLite, auto-fusing every `N` submissions | `0` ok · `1` input error · `3` `--fail-on-escalation` (`v1 → v2` risk worsened) |
| `delta-t fuse` | Run LLM-gated Exploit-Chain Fusion across a scope or full DB, rewrite affected reports to `v2+`, and fire Bold Red Escalation Alerts | `0` ok · `1` input error · `3` `--fail-on-escalation` (`v1 → v2` risk worsened) |
| `delta-t ledger` | Query stored submissions, immutable `v1 → v2+` audit trails, verified chains, and export single-file Executive HTML Dossiers (`--export-html`) | `0` ok · `1` input error |

---

## Quickstart (Zero External Dependencies — Pure Python 3.10+)

`delta-t` ships as a pure-Python universal wheel (`py3-none-any.whl`) with **zero external runtime dependencies** and runs identically on **macOS, Linux, and Windows** (verified on every commit across Ubuntu, macOS, and Windows in CI).

### macOS & Linux — Homebrew (Recommended)
```bash
brew install ThatRetiredDude/tap/delta-t
delta-t --version
```

### macOS, Linux & Windows — `uv` / `pipx` / `pip` (No `git` Required)
```bash
# Isolated install with uv (creates native `delta-t` / `delta-t.exe` shim):
uv tool install https://github.com/ThatRetiredDude/delta-t/releases/download/v0.4.5/delta_t-0.4.5-py3-none-any.whl

# Or with pipx:
pipx install https://github.com/ThatRetiredDude/delta-t/releases/download/v0.4.5/delta_t-0.4.5-py3-none-any.whl

# Or directly with pip (PowerShell / CMD / Bash — Python 3.10+):
python -m pip install https://github.com/ThatRetiredDude/delta-t/releases/download/v0.4.5/delta_t-0.4.5-py3-none-any.whl
```

### From Source (Contributors / `dev` Branch)
```bash
git clone https://github.com/ThatRetiredDude/delta-t.git
cd delta-t
python -m pip install -e .
```

*(Both `delta-t` and legacy `carver-v` CLI commands are installed. Every GitHub Release includes `SHA256SUMS.txt` and SLSA Build Provenance Attestations.)*

### 1. Live Point-and-Shoot by CVE or GHSA
```bash
delta-t assess \
  --repo apache/logging-log4j2 \
  --cve CVE-2021-44228 \
  --exposure internet \
  --mission-tier hvasset
```

### 2. Local / Air-Gapped Enclave Mode & Operational Contact (`--offline`, `--clock-origin`, `--contact-observed`)
```bash
delta-t assess \
  --repo ./auth-gateway \
  --cwe CWE-89 \
  --cvss "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y" \
  --exposure internet \
  --mission-tier hvasset \
  --data secrets-pii \
  --clock-origin private-discovery \
  --contact-observed \
  --offline
```

<p align="center">
  <img src="assets/delta-t-offline.png" alt="delta-t offline air-gapped CVSS v4.0 and operational contact assessment" width="900">
</p>

### 3. Standalone `MT` Overlay (and Optional Full SARIF Export)
```bash
# Trim stdout (text / json / markdown) to the standalone MT overlay:
delta-t assess \
  --repo . \
  --cwe CWE-89 \
  --cvss 8.8 \
  --mt-overlay-mode hybrid \
  --mt-only

# Export full SARIF v2.1.0 for GitHub Code Scanning alongside stdout:
delta-t assess \
  --repo . \
  --cwe CWE-89 \
  --cvss 8.8 \
  --sarif-out results/delta-t.sarif
```
*(Note: `--mt-only` trims text, JSON, and Markdown stdout to the standalone `MT` overlay; `--sarif-out` always emits a complete SARIF v2.1.0 report.)*

<p align="center">
  <img src="assets/delta-t-mt-only.png" alt="delta-t standalone MT overlay with numeric CBS" width="900">
</p>

### 4. Reusable GitHub Action
```yaml
- uses: ThatRetiredDude/delta-t@v0
  with:
    target-repo: "."
    cve: "CVE-2024-3094"
    exposure: "internet"
    mission-tier: "prod"
    ssvc-role: "deployer"
    mission-impact: "mission_failure"
    comment: "true"
    sarif-file: "delta-t.sarif"
    fail-on-ssvc: "IMMEDIATE"
    fail-on-tempo: "BEHIND"
```

<p align="center">
  <img src="assets/delta-t-ci-gate.png" alt="delta-t GitHub Action PR summary in CERT/CC Deployer v1.0.0 mode, SARIF v2.1.0, and CI policy gate" width="900">
</p>

### 5. Multi-Scanner, SBOM, OpenVEX & Bugcrowd VRT Mode
```bash
# Ingest Trivy / Grype / OSV-Scanner / Dependabot / SARIF / CycloneDX / SPDX in one pass,
# emitting SARIF + OpenVEX v0.2.0 (`not_affected` for pruned deps) + standalone HTML dossier:
delta-t batch \
  --repo . \
  --from trivy-results.json \
  --exposure internet \
  --mission-tier prod \
  --ssvc-role deployer \
  --sarif-out delta-t-batch.sarif \
  --vex-out delta-t.vex.json \
  --html-out delta-t-batch.html \
  --fail-on IMMEDIATE \
  --fail-on-tempo BEHIND

# Score a bug-bounty / pentest finding directly by Bugcrowd VRT ID or P1-P5 tier:
delta-t assess --repo . --vrt idor --exposure internet --mission-tier prod --ssvc-role deployer
```

<p align="center">
  <img src="assets/delta-t-batch.png" alt="delta-t multi-scanner batch triage with devDependency reachability pruning" width="900">
</p>

### 6. Local-First Δt Fusion Center (Exploit-Chain Discovery, BYO-API Verifier & `v2` Escalation Alerts)
Modern vulnerability triage fails when two `Medium` findings submitted days apart combine into an unauthenticated `Critical` compromise. The **Δt Fusion Center** persists every incoming submission locally in SQLite (`~/.local/share/delta-t/fusion.db` or `--db <path>`, zero outbound traffic by default) across four asset scopes:

```text
company / org  ──►  app / program  ──►  repo / host  ──►  surface (URL / endpoint / component)
```

Every `N` submissions (`--fuse-every N`, configurable per `surface`, `repo`, `app`, or `company`), `delta-t` runs a **Fail-Closed 3-Step Chain Sandwich** where **only LLM-verified chains can rewrite `v1 → v2` or trigger a Bold Red Alert**:
1. **Step 1 — `$0` Anti-Gaming CWE & CVSS Math Prefilter:** Eliminates ~90% of impossible/non-synergistic `O(N²)` pairs in `< 5ms` (blocking `Low` coattail hitchhiking, forbidding read-only `VI:N` traversals from driving write-dependent exec sinks, and requiring a real `AV`/`PR`/`AT`/`AC` barrier collapse or complementary `High` `C`+`I` synthesis).
2. **Step 2 — Mandatory BYO-API LLM Semantic Proof (`.env`, CLI Flags & Interactive Terminal Prompt):**
   - **Where endpoints & keys can be set (in precedence order):** CLI `--llm-url` / shell `export` → `--env-file <path>` → `./.env` → repo `.env` → `~/.config/delta-t/.env` → **interactive terminal prompt** (hidden echo via `getpass`, optional `chmod 0600` `.env` save).
   - **Providers & Decoupled Wire Styles (`--llm-style` / `DELTA_T_LLM_STYLE`):** Native support for **Anthropic** (`ANTHROPIC_API_KEY`), **OpenAI** (`OPENAI_API_KEY`), **DeepSeek** (`DEEPSEEK_API_KEY` — both `/chat/completions` and `/anthropic/v1/messages`, plus `<think>...</think>` stripping for `deepseek-reasoner` / R1), **Gemini** (`GEMINI_API_KEY`), **Ollama** (`OLLAMA_HOST`), and any custom gateway/proxy URL across `openai-chat` (`/v1/chat/completions`), `openai-responses` (`/v1/responses`), `anthropic` (`/v1/messages`), or `gemini` (`:generateContent`).
   - **Reasoning Effort & Tuning (`--llm-effort` / `DELTA_T_LLM_EFFORT`):** `auto | none | low | medium | high | max` (maps automatically to OpenAI `reasoning_effort` / `reasoning.effort`, Anthropic Extended Thinking `budget_tokens`, DeepSeek `deepseek-reasoner` vs `deepseek-chat`, and Gemini `thinkingBudget`), plus `--llm-max-tokens`, `--llm-temperature`, `--llm-timeout`, and `DELTA_T_LLM_HEADERS` (see [`.env.example`](.env.example)).
   - Without LLM verification (`confidence >= 0.75`), `delta-t` fails closed — zero `v2` rewrites and zero false red alerts.

| Provider (`--llm`) | Default Wire Style (`--llm-style`) | `.env` Key / Endpoint | `--llm-effort` (`low..max`) Mapping |
| :--- | :--- | :--- | :--- |
| `anthropic` | `anthropic` (`POST .../v1/messages`) | `ANTHROPIC_API_KEY` (+ optional `DELTA_T_LLM_URL`) | Extended Thinking `thinking.budget_tokens` (`1024..8192`, omits `temperature`) |
| `openai` | `openai-chat` or `openai-responses` | `OPENAI_API_KEY` (+ optional `DELTA_T_LLM_URL`) | `reasoning_effort` (`/chat/completions`) or `reasoning.effort` (`/v1/responses`) |
| `deepseek` | `openai-chat` or `anthropic` | `DEEPSEEK_API_KEY` (`api.deepseek.com` or `/anthropic`) | Selects `deepseek-reasoner` (`max_tokens >= 4096`) vs `deepseek-chat` + strips `<think>` |
| `gemini` | `gemini` (`POST ...:generateContent`) | `GEMINI_API_KEY` (`x-goog-api-key` header) | `generationConfig.thinkingConfig.thinkingBudget` (`0..8192`) |
| `ollama` | `openai-chat` | `OLLAMA_HOST` (default `http://localhost:11434`) | Local model (`llama3.1` / `deepseek-r1` with `<think>` brace-safe stripping) |
| `custom` | Any (`openai-chat` / `openai-responses` / `anthropic` / `gemini`) | `DELTA_T_LLM_URL` + `DELTA_T_LLM_API_KEY` + `DELTA_T_LLM_HEADERS` | Follows selected `--llm-style` |

3. **Step 3 — Deterministic Math Re-Score & Bold Red Escalation Gate:** The LLM **never picks a score** (preventing prompt-injection or vibes inflation). Once the LLM confirms the concrete handoff, `delta-t`'s exact FIRST.org CVSS v4.0 + `CARVER-V` engine computes `v2`, marks `v1` as `superseded`, records `v_diff` in `audit_trail["FUSION"]`, and fires an **ANSI Bold Red (`\033[1;31m`) escalation banner** (plus optional `--notify-webhook` and `--fail-on-escalation` exit code `3`).

```bash
# 0. Configure your BYO-API key in .env (or skip and let `delta-t` prompt you in the terminal):
cp .env.example .env

# 1. Ingest single findings, Markdown advisories (--from-advisory), OR an entire scanner/SARIF/SBOM scan (--from-scanner):
delta-t ingest \
  --repo owner/payments-api \
  --from-scanner trivy-results.json \
  --company acme-corp \
  --app checkout \
  --fuse-every 5 \
  --report-dir ./reports

# 2. Run on-demand Chain Fusion (reads .env, or prompts in terminal for endpoint + key if unset):
delta-t fuse \
  --scope owner/payments-api \
  --report-dir ./reports \
  --fail-on-escalation

# 3. Query stored submissions, v1 -> v2 diffs, or export a self-contained Executive HTML Dossier:
delta-t ledger --repo owner/payments-api --escalated-only --export-html fusion-dossier.html
```

<p align="center">
  <img src="assets/delta-t-fusion.png" alt="delta-t Fusion Center LLM-verified v1 to v2 exploit-chain escalation alert" width="900">
</p>

### 7. Optional Cloudflare Edge Companion (`https://deltat.dev` — Multi-Page Observatory, `D1` & Private `R2` Vault)
`delta-t` ships as a **100% standalone zero-dependency CLI & GitHub Action** with **zero default phone-home**. For teams wanting sub-10ms edge threat-intel lookups, browser-based OODA triage, shareable CVE permalinks, dynamic README badges, and encrypted private artifact archiving, see [`cloudflare-companion/`](cloudflare-companion/README.md):

- **Live Multi-Page Observatory & `428,094`-Entry Historical Ledger (`1999–2026`):** https://deltat.dev ([Triage Workbench](https://deltat.dev/triage) · [428k Ledger Explorer](https://deltat.dev/ledger) · [API & Docs](https://deltat.dev/docs)) — sub-5ms `FTS5` search comparing Legacy CVSS against `Δt` (`Prod MT:4` vs `Federal HVA / Legacy MT:2`) across 28 years of vulnerability history (**Hall of Infamy**, plus current-snapshot threat-intel-assisted ledger groupings of **`551` Silent Killers**, **`8,146` Paper Tigers**, and **`254` Bugcrowd VRT** classes — reflecting current KEV/EPSS feeds rather than absolute proofs of non-exploitation).
- **Shareable CVE & VRT Permalinks (with Open Graph cards):** `https://deltat.dev/cve/CVE-2025-29927` · `https://deltat.dev/triage?repo=vercel/next.js&cve=CVE-2025-29927&ssvc_role=deployer`
- **Dynamic SVG Tempo Badges:** `https://deltat.dev/badge/<owner>/<repo>/<CVE>.svg`
- **Opt-In Edge D1 Mirror (KEV + EPSS + Advisories in 1 Round-Trip):**
  ```bash
  delta-t assess \
    --repo vercel/next.js \
    --cve CVE-2025-29927 \
    --intel-mirror https://deltat.dev
  ```
- **Private R2 Vault (`/api/v1/vault/*`):** Public `r2.dev` access disabled; gated by constant-time SHA-256 `timingSafeEqual` Bearer key verification for signed SARIF/calibration bundles.

<p align="center">
  <img src="assets/delta-t-observatory.png" alt="deltat.dev live Cloudflare Edge Observatory and 428k historical ledger" width="900">
</p>

---

## Documentation & Standards

- **Live Observatory & 428k Historical Explorer:** https://deltat.dev
- **Operational Doctrine, Core Assumptions & $t_0$ Clock-Start:** [`DOCTRINE.md`](DOCTRINE.md)
- **Comprehensive Wiki & Operator Manual (Live GitHub Wiki + Offline Mirror):** https://github.com/ThatRetiredDude/delta-t/wiki · [`docs/wiki/Home.md`](docs/wiki/Home.md)
  - [`00 — Doctrine & OODA Clock`](docs/wiki/00-Doctrine-Assumptions-and-OODA-Clock.md) · [`01 — Quickstart Guide`](docs/wiki/01-Quickstart-Guide.md) · [`02 — Math & CARVER-V Engine`](docs/wiki/02-Math-and-CARVER-V-Engine.md) · [`03 — Fusion Center & BYO-LLM`](docs/wiki/03-Fusion-Center-and-BYO-LLM.md) · [`04 — CI/CD, Batch & Cloudflare`](docs/wiki/04-CI-CD-Batch-and-Cloudflare-Companion.md) · [`05 — Complete A–Z & 118-Rule Index`](docs/wiki/05-CLI-Env-and-Rule-Index.md)
- **Contributor, Agent & Maintainer Rules:** [`AGENTS.md`](AGENTS.md)
- **Formal Draft Standard:** [`SPEC.md`](SPEC.md)
- **Security & Coordinated Disclosure Policy:** [`SECURITY.md`](SECURITY.md) ([Report Privately](https://github.com/ThatRetiredDude/delta-t/security/advisories/new))
- **JSON Schema (Draft 2020-12):** [`schemas/carver-v-1.0.schema.json`](schemas/carver-v-1.0.schema.json)
- **License & Attribution:** [Apache License 2.0](LICENSE) — Copyright 2026 `@ThatRetiredDude`; see [`NOTICE`](NOTICE) and [`CITATION.cff`](CITATION.cff) (FIRST.org CVSS v4.0 lookup tables in `src/delta_t/cvss4_tables.py` under BSD-2-Clause).

> **Disclaimer of Warranty (Apache-2.0 §7):** Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an **"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND**, either express or implied. See [`LICENSE`](LICENSE) for the specific language governing permissions and limitations under the License.
