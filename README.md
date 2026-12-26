# Δt (`delta-t`) — Defender vs. Attacker Time Margin
**Bridging the gap between two very different kinds of assholes: legacy compliance triage and warfighter tempo.**

> **Can your 80% containment guardrail land *before* an automated adversary exploits the bug?**
> **Target-centric `CARVER-V` vulnerability triage, standalone `MT` (Mitigation Tempo) CVSS overlay, and CISA SSVC scoring — pure zero-dependency Python stdlib.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Status: Alpha 0.3.0](https://img.shields.io/badge/Status-Pre--Beta%200.3.0-orange.svg)](SPEC.md)
[![Wiki & Operator Manual](https://img.shields.io/badge/Docs-Comprehensive_Wiki-10b981.svg)](https://github.com/ThatRetiredDude/delta-t/wiki)
[![Live Ledger: 428k CVEs & VRTs](https://img.shields.io/badge/Historical_Ledger-428%2C094_Scored-0ea5e9.svg)](https://delta-t.phrdgjz6zd.workers.dev)

<p align="center">
  <img src="assets/delta-t-social-preview.png" alt="Δt — Defender Tempo vs. Adversary Exploit Velocity" width="840">
</p>

## Table of Contents
- [Core Time-Margin Math ($\Delta t, \rho, \lambda$)](#core-time-margin-math)
- [Two Ways to Adopt (`/MT` Overlay vs. `CARVER-V`)](#two-ways-to-adopt-trojan-horse-modularity)
- [Key Capabilities in `0.3.0`](#key-capabilities-in-030)
- [CLI Subcommands & Exit Codes](#cli-subcommands--exit-codes)
- [Quickstart & Operating Modes (`1–7`)](#quickstart-zero-external-dependencies--pure-python-39)
  - [6. Local-First Δt Fusion Center (`.env`, BYO-API Styles, DeepSeek & Effort Levels)](#6-local-first-δt-fusion-center-exploit-chain-discovery-byo-api-verifier--v2-escalation-alerts)
  - [7. Optional Cloudflare Edge Companion & `428,094`-Entry Historical Explorer](#7-optional-cloudflare-edge-companion-d1--private-r2-vault--dynamic-badges)
- [Documentation & Standards](#documentation--standards)

---

## Core Time-Margin Math

$$\Delta t = \tau_A - \tau_D \qquad \rho = \frac{\tau_A}{\tau_D}$$

* **$\tau_D$** — **Defender Time Constant** (minutes to deploy an $\eta = 80$% containment guardrail, inferred from verified CI tests, WAF/gateway/feature-flag primitives, and CWE feasibility → **`MT:1–5`**).
* **$\tau_A$** — **Adversary Time Constant** (minutes to discover, weaponize, and reach the flaw, derived via **CARVER-V** + live **CISA KEV / FIRST EPSS / PoC** telemetry).
* **$\rho \ge 1.5\times$ (`INSIDE`):** Defender operates **inside** the adversary's OODA loop.
* **$0.67\times \le \rho < 1.5\times$ (`CONTESTED`):** Tempo parity — deploy the 80% containment guardrail immediately before adversary weaponization pulls ahead.
* **$\rho < 0.67\times$ (`BEHIND`):** Adversary operates **inside** the defender's loop — human 14-day patch queues will be overrun.
* When live **EPSS** is present, `delta-t` computes the exact survival hazard rate $\lambda_{\text{day}} = -\ln(1-\text{EPSS})/30\text{d}$ (`lambda_per_day`, conservative upper bound for air-gapped assets) and quantifies the exact 14-day window breach-risk drop of shipping an 80% guardrail at $\tau_D$ vs. waiting for a 100% patch.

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
Point `delta-t` at any GitHub repository (`owner/repo`, URL, or local checkout, with `--path` for monorepos) + a `--cve` / `--ghsa` (or explicit `--cwe` + `--cvss`). Under the hood, **CARVER-V** adapts the U.S. Special Operations / DHS **CARVER** matrix into a deterministic, auditable 6-axis operational vector mapped cleanly to the official 36-row **4-factor CISA SSVC Coordinator/Federal Decision Tree**:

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

## Key Capabilities in `0.3.0`

- **Local-First Δt Fusion Center (`delta-t ingest`, `delta-t fuse`, `delta-t ledger`):** Organizes incoming bug-bounty or AppSec submissions in local SQLite by **`company → app → repo → surface`**, auto-triggers **LLM-Gated Exploit-Chain Fusion** every `N` submissions (`Step 1`: `$0` anti-gaming CWE/CVSS math prefilter; `Step 2`: **mandatory** BYO-API LLM handoff proof loaded from `.env` or prompted interactively in the terminal; `Step 3`: deterministic CVSS v4.0 + `CARVER-V` math re-scoring), rewrites affected reports from **`v1 → v2`** with immutable audit-trail diffs, and triggers a **bold red escalation alert** only on LLM-verified escalations.
- **Native Multi-Scanner Batch Triage (`delta-t batch --from ...`):** Auto-detects **Trivy, Grype, OSV-Scanner, GitHub Dependabot, `pip-audit`, SARIF v2.1.0, and JSONL/CVE lists** — scans the repo once, batch-queries FIRST.org EPSS (100 CVEs/call) + CISA KEV, collapses high-CVSS noise, and ranks findings warfighter-first.
- **Dependency Reachability & `devDependency` Pruning:** Cross-checks manifests (`package.json`, `pyproject.toml`, `requirements*.txt`, `Cargo.toml`, `go.mod`) and live AST imports so `devDependencies` / test-only / unimported packages get deterministically pruned (`A-DEV-DEP-ONLY`, `A-PKG-UNIMPORTED`).
- **2D Policy Gates (`--fail-on` + `--fail-on-tempo`) & Pre-Exploit Tempo Deficit Alerts:** Exposes `[Δt_p10 .. Δt_p90]` confidence intervals, CISA KEV ransomware 15m velocity floors, and flags reachable `MT:1–2` repos that are `SSVC: TRACK` today but structurally `BEHIND` (`ρ <= 0.25x`) once a PoC drops.
- **207-CWE Catalog + Native Bugcrowd VRT (`--vrt P1..P5 | idor | sqli | ...`) & All-Time Historical Ledger (`1999–2026`):** Empirically calibrated across **`428,094` historical CVEs & Bugcrowd VRT leaves (`856,188` dual-posture assessments from `1999–2026`, including `61,228` CVSS v4.0, `251,550` CVSS v3.1, `43,084` CVSS v3.0, `71,978` CVSS v2.0 `CBS` findings, and `254` VRT classes)** — achieving **`99.26%` network KEV recall** (vs `38.95%` for `CVSS >= 9.0`), **`99.97%` non-safety high-CVSS/low-EPSS noise compression** (`117,460` cases), **`99.28%` metric-aligned `v3.1↔v4.0` SSVC parity**, **`96.78%` explicit CWE catalog coverage**, and **`0` crashes** at `62,359` assessments/sec (see [`benchmarks/README.md`](benchmarks/README.md)).
- **Exact FIRST.org CVSS v4.0 MacroVector Engine (`EQ1–EQ6`)** + exact CVSS v3.0/v3.1 scoring, **SARIF v2.1.0** (`--format sarif` / `--sarif-out`), and reusable **GitHub Action (`action.yml`)** — 100% zero external dependencies.

---

## CLI Subcommands & Exit Codes

| Command | Purpose | Policy Exit Codes |
| :--- | :--- | :--- |
| `delta-t assess` | Assess a single CVE, GHSA, CWE+CVSS, or Bugcrowd VRT against a repo/subpath (`text`, `json`, `sarif`, `markdown`, `--mt-only`) | `0` ok · `1` input error · `2` `--fail-on` / `--fail-on-tempo` breached |
| `delta-t batch` | Ingest Trivy, Grype, OSV-Scanner, Dependabot, `pip-audit`, SARIF, or CVE lists in one repo scan & prune unreachable `devDependencies` | `0` ok · `1` input error · `2` `--fail-on` / `--fail-on-tempo` breached |
| `delta-t manual` | Directly evaluate an explicit 7-axis `CARVER-V` + `MT` vector (`1–5` per axis) | `0` ok · `1` input error |
| `delta-t ingest` | Persist a finding (`v1`) into the local Fusion Center SQLite ledger (`company → app → repo → surface`), auto-fusing every `N` submissions | `0` ok · `1` input error · `3` `--fail-on-escalation` (`v1 → v2` risk worsened) |
| `delta-t fuse` | Run LLM-gated Exploit-Chain Fusion across a scope or full DB, rewrite affected reports to `v2+`, and fire Bold Red Escalation Alerts | `0` ok · `1` input error · `3` `--fail-on-escalation` (`v1 → v2` risk worsened) |
| `delta-t ledger` | Query stored submissions, immutable `v1 → v2+` revision audit trails, and verified exploit chains | `0` ok · `1` input error |

---

## Quickstart (Zero External Dependencies — Pure Python 3.9+)

```bash
git clone https://github.com/ThatRetiredDude/delta-t.git
cd delta-t
pip install -e .
```

*(Both `delta-t` and legacy `carver-v` CLI commands are installed.)*

### 1. Live Point-and-Shoot by CVE or GHSA
```bash
delta-t assess \
  --repo owner/service-repo \
  --cve CVE-2021-44228 \
  --exposure internet \
  --mission-tier hvasset
```

### 2. Local / Air-Gapped Enclave Mode (Zero Outbound Network Calls)
```bash
delta-t assess \
  --repo /path/to/monorepo \
  --path services/auth-gateway \
  --cwe CWE-89 \
  --cvss "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y" \
  --mission-tier hvasset \
  --data secrets-pii \
  --kev-file /opt/feeds/known_exploited_vulnerabilities.json \
  --offline
```

<p align="center">
  <img src="assets/delta-t-offline.png" alt="delta-t offline air-gapped CVSS v4.0 assessment" width="900">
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
- uses: ThatRetiredDude/delta-t@main
  with:
    target-repo: "."
    cve: "CVE-2024-3094"
    exposure: "internet"
    mission-tier: "prod"
    comment: "true"
    sarif-file: "delta-t.sarif"
    fail-on-ssvc: "ACT"
```

<p align="center">
  <img src="assets/delta-t-ci-gate.png" alt="delta-t GitHub Action PR summary, SARIF v2.1.0, and CI policy gate" width="900">
</p>

### 5. Multi-Scanner Batch Triage & Bugcrowd VRT Mode
```bash
# Ingest a full Trivy / Grype / OSV-Scanner / Dependabot / SARIF report in one pass:
delta-t batch \
  --repo . \
  --from trivy-results.json \
  --exposure internet \
  --mission-tier prod \
  --sarif-out delta-t-batch.sarif \
  --fail-on ACT \
  --fail-on-tempo BEHIND

# Score a bug-bounty / pentest finding directly by Bugcrowd VRT ID or P1-P5 tier:
delta-t assess --repo . --vrt idor --exposure internet --mission-tier prod
```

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

# 1. Ingest individual findings (or Markdown advisories via --from-advisory); auto-fuses every N=5 submissions:
delta-t ingest \
  --repo owner/payments-api \
  --company acme-corp \
  --app checkout \
  --surface /v1/webhook/preview \
  --cwe CWE-918 \
  --cvss "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:L/SI:N/SA:N" \
  --fuse-every 5 \
  --report-dir ./reports

# 2. Run on-demand Chain Fusion (reads .env, or prompts in terminal for endpoint + key if unset):
delta-t fuse \
  --scope owner/payments-api \
  --report-dir ./reports \
  --fail-on-escalation

# 3. Query stored submissions, v1 -> v2 revision history, and active exploit chains:
delta-t ledger --repo owner/payments-api --escalated-only
```

### 7. Optional Cloudflare Edge Companion (`D1` + Private `R2` Vault + Dynamic Badges)
`delta-t` ships as a **100% standalone zero-dependency CLI & GitHub Action** with **zero default phone-home**. For teams wanting sub-10ms edge threat-intel lookups, browser-based OODA triage, dynamic README badges, and encrypted private artifact archiving, see [`cloudflare-companion/`](cloudflare-companion/README.md):

- **Live Observatory & All-Time Historical Ledger (`1999–2026`, `428,094` CVEs & VRTs Scored):** `https://delta-t.phrdgjz6zd.workers.dev` — sub-5ms `FTS5` full-text search comparing Legacy CVSS against `Δt` (`Prod MT:4` vs `Federal HVA / Legacy MT:2`) across 28 years of vulnerability history (**Hall of Infamy**, **`551` Silent Killers** where `CVSS < 7.0` was actively exploited, **`8,146` Paper Tigers** where `CVSS 9.0–10.0` compressed to `TRACK`, and all **`254` Bugcrowd VRT** classes).
- **Dynamic SVG Tempo Badges:** `https://delta-t.phrdgjz6zd.workers.dev/badge/<owner>/<repo>/<CVE>.svg`
- **Opt-In Edge D1 Mirror (KEV + EPSS + Advisories in 1 Round-Trip):**
  ```bash
  delta-t assess \
    --repo vercel/next.js \
    --cve CVE-2025-29927 \
    --intel-mirror https://delta-t.phrdgjz6zd.workers.dev
  ```
- **Private R2 Vault (`/api/v1/vault/*`):** Public `r2.dev` access disabled; gated by constant-time SHA-256 `timingSafeEqual` Bearer key verification for signed SARIF/calibration bundles.

---

## Documentation & Standards

- **Comprehensive Wiki & Operator Manual (Live GitHub Wiki + Offline Mirror):** https://github.com/ThatRetiredDude/delta-t/wiki · [`docs/wiki/Home.md`](docs/wiki/Home.md)
  - [`01 — Quickstart Guide`](docs/wiki/01-Quickstart-Guide.md) · [`02 — Math & CARVER-V Engine`](docs/wiki/02-Math-and-CARVER-V-Engine.md) · [`03 — Fusion Center & BYO-LLM`](docs/wiki/03-Fusion-Center-and-BYO-LLM.md) · [`04 — CI/CD, Batch & Cloudflare`](docs/wiki/04-CI-CD-Batch-and-Cloudflare-Companion.md) · [`05 — Complete A–Z & 96-Rule Index`](docs/wiki/05-CLI-Env-and-Rule-Index.md)
- **Formal Draft Standard:** [`SPEC.md`](SPEC.md)
- **Security & Coordinated Disclosure Policy:** [`SECURITY.md`](SECURITY.md) ([Report Privately](https://github.com/ThatRetiredDude/delta-t/security/advisories/new))
- **JSON Schema (Draft 2020-12):** [`schemas/carver-v-1.0.schema.json`](schemas/carver-v-1.0.schema.json)
- **License & Attribution:** [Apache License 2.0](LICENSE) — Copyright 2026 `@ThatRetiredDude`; see [`NOTICE`](NOTICE) and [`CITATION.cff`](CITATION.cff) (FIRST.org CVSS v4.0 lookup tables in `src/delta_t/cvss4_tables.py` under BSD-2-Clause).

> **Disclaimer of Warranty (Apache-2.0 §7):** Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an **"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND**, either express or implied. See [`LICENSE`](LICENSE) for the specific language governing permissions and limitations under the License.
