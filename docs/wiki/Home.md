# Δt (`delta-t`) Comprehensive Wiki & Operator Manual

> **Defender Tempo ($\tau_D$) vs. Adversary Exploit Velocity ($\tau_A$)**
> Bridging legacy compliance vulnerability triage (`CVSS`, `VRT`, `EPSS`, `KEV`) and warfighter OODA-loop containment (`CARVER-V`, `/MT:1–5`, `CISA SSVC`, and LLM-verified multi-finding exploit-chain fusion) — **100% zero-dependency Python `>=3.10` stdlib** under the **Apache-2.0 License** by `@ThatRetiredDude` · **Live Observatory: https://deltat.dev**

---

## Master Table of Contents

0. **[00 — Operational Doctrine, Core Assumptions & When the OODA Clock Starts ($t_0$)](00-Doctrine-Assumptions-and-OODA-Clock.md)**
   - [0.1 What Δt Is — and What It Is Not](00-Doctrine-Assumptions-and-OODA-Clock.md#01-what-δt-is--and-what-it-is-not)
   - [0.2 Seven Core Operational Assumptions (Intelligence Realism)](00-Doctrine-Assumptions-and-OODA-Clock.md#02-seven-core-operational-assumptions-intelligence-realism)
   - [0.3 When Does the OODA Clock Actually Start? ($t_0$ Regimes & Unsuccessful Attack = Contact)](00-Doctrine-Assumptions-and-OODA-Clock.md#03-when-does-the-ooda-clock-actually-start-t_0-regimes)
   - [0.4 CLI & Edge API Examples (`--contact-observed`, `--clock-origin`)](00-Doctrine-Assumptions-and-OODA-Clock.md#04-cli--edge-api-examples)
1. **[01 — Quickstart Guide (5 Minutes to First Triage)](01-Quickstart-Guide.md)**
   - [1.1 Installation & Zero-Dependency Guarantee](01-Quickstart-Guide.md#11-installation--zero-dependency-guarantee)
   - [1.2 Live CVE / GHSA Point-and-Shoot Assessment](01-Quickstart-Guide.md#12-live-cve--ghsa-point-and-shoot-assessment)
   - [1.3 Bugcrowd VRT & Raw CWE + CVSS Triage (0-Day / Pentest Mode)](01-Quickstart-Guide.md#13-bugcrowd-vrt--raw-cwe--cvss-triage-0-day--pentest-mode)
   - [1.4 Air-Gapped / Classified Enclave Mode (`--offline`)](01-Quickstart-Guide.md#14-air-gapped--classified-enclave-mode---offline)
   - [1.5 Drop-In Standalone `/MT` CVSS Overlay (`--mt-only`)](01-Quickstart-Guide.md#15-drop-in-standalone-mt-cvss-overlay---mt-only)
   - [1.6 Multi-Scanner Batch Triage (`delta-t batch`)](01-Quickstart-Guide.md#16-multi-scanner-batch-triage-delta-t-batch)
   - [1.7 3-Command Fusion Center Setup (`ingest` → `fuse` → `ledger`)](01-Quickstart-Guide.md#17-3-command-fusion-center-setup-ingest--fuse--ledger)
   - [1.8 Output Formats (`text`, `json`, `sarif`, `markdown`)](01-Quickstart-Guide.md#18-output-formats-text-json-sarif-markdown)
2. **[02 — Time-Margin Math, CARVER-V & CISA SSVC Engine](02-Math-and-CARVER-V-Engine.md)**
   - [2.1 Core Clock Equations ($\tau_D, \tau_A, \Delta t, \rho$)](02-Math-and-CARVER-V-Engine.md#21-core-clock-equations)
   - [2.2 Constant-Hazard EPSS Exploitation-Activity Prior ($\lambda_{\text{day}}$) & Modeled Exposure Reduction ($\eta = 0.80$)](02-Math-and-CARVER-V-Engine.md#22-constant-hazard-epss-exploitation-activity-prior--modeled-exposure-reduction)
   - [2.3 Deterministic Sensitivity Bands (`tempo_band`) & Pre-Exploit Tempo Deficit](02-Math-and-CARVER-V-Engine.md#23-deterministic-sensitivity-bands-tempo_band--pre-exploit-tempo-deficit)
   - [2.4 The 7 Axes of `CARVER-V/MT` (`C`, `A`, `R`, `V`, `E`, `Rz`, `MT`)](02-Math-and-CARVER-V-Engine.md#24-the-7-axes-of-carver-vmt)
   - [2.5 Multi-Language AST Code Inspection & Anti-Gaming Invariants](02-Math-and-CARVER-V-Engine.md#25-multi-language-ast-code-inspection--anti-gaming-invariants)
   - [2.6 CVSS v3.0 / v3.1 / v4.0 (`EQ1–EQ6`) & Numeric `CBS` Modes](02-Math-and-CARVER-V-Engine.md#26-cvss-v30--v31--v40-eq1eq6--numeric-cbs-modes)
   - [2.7 207-CWE Guardrail Feasibility Catalog & 32 Bugcrowd VRT CLI Presets](02-Math-and-CARVER-V-Engine.md#27-207-cwe-guardrail-feasibility-catalog--32-bugcrowd-vrt-cli-presets)
   - [2.8 Vendored SSVC Trees (36-Row CISA Coordinator & 72-Row CERT/CC Deployer)](02-Math-and-CARVER-V-Engine.md#28-vendored-ssvc-trees-36-row-cisa-coordinator--72-row-certcc-deployer)
3. **[03 — Δt Fusion Center & BYO-API LLM Chain Verifier](03-Fusion-Center-and-BYO-LLM.md)**
   - [3.1 Why Single-Finding Triage Misses Compound Chains](03-Fusion-Center-and-BYO-LLM.md#31-why-single-finding-triage-misses-compound-chains)
   - [3.2 4-Tier Asset Scope Hierarchy (`company → app → repo → surface`)](03-Fusion-Center-and-BYO-LLM.md#32-4-tier-asset-scope-hierarchy-company--app--repo--surface)
   - [3.3 Fail-Closed 3-Step Chain Sandwich ("LLM Decides the Link, Math Decides the Score")](03-Fusion-Center-and-BYO-LLM.md#33-fail-closed-3-step-chain-sandwich)
   - [3.4 Chain Roles, 8 Catalyst Transitions & Anti-Gaming Rules](03-Fusion-Center-and-BYO-LLM.md#34-chain-roles-8-catalyst-transitions--anti-gaming-rules)
   - [3.5 Where All to Set Your LLM Endpoint & API Key (6 Precedence Tiers)](03-Fusion-Center-and-BYO-LLM.md#35-where-all-to-set-your-llm-endpoint--api-key-6-precedence-tiers)
   - [3.6 Decoupled Wire Styles (`openai-chat`, `openai-responses`, `anthropic`, `gemini`)](03-Fusion-Center-and-BYO-LLM.md#36-decoupled-wire-styles-openai-chat-openai-responses-anthropic-gemini)
   - [3.7 DeepSeek (`deepseek-chat` & `deepseek-reasoner`) & Reasoning Effort (`--llm-effort`)](03-Fusion-Center-and-BYO-LLM.md#37-deepseek-deepseek-chat--deepseek-reasoner--reasoning-effort---llm-effort)
   - [3.8 Immutable `v1 → v2+` Report Rewrites, Bold Red Alerts & Webhooks](03-Fusion-Center-and-BYO-LLM.md#38-immutable-v1--v2-report-rewrites-bold-red-alerts--webhooks)
   - [3.9 SQLite Ledger Schema (`fusion.db` → Cloudflare `D1` Portable)](03-Fusion-Center-and-BYO-LLM.md#39-sqlite-ledger-schema-fusiondb--cloudflare-d1-portable)
4. **[04 — CI/CD GitHub Action, Multi-Scanner Batch & Cloudflare Companion](04-CI-CD-Batch-and-Cloudflare-Companion.md)**
   - [4.1 Reusable GitHub Action (`action.yml`) Reference](04-CI-CD-Batch-and-Cloudflare-Companion.md#41-reusable-github-action-actionyml-reference)
   - [4.2 2D Policy Gates (`--fail-on` SSVC + `--fail-on-tempo` OODA)](04-CI-CD-Batch-and-Cloudflare-Companion.md#42-2d-policy-gates---fail-on-ssvc----fail-on-tempo-ooda)
   - [4.3 SARIF v2.1.0 & GitHub Code Scanning Integration](04-CI-CD-Batch-and-Cloudflare-Companion.md#43-sarif-v210--github-code-scanning-integration)
   - [4.4 Multi-Scanner Batch Ingestion & `devDependency` Reachability Pruning](04-CI-CD-Batch-and-Cloudflare-Companion.md#44-multi-scanner-batch-ingestion--devdependency-reachability-pruning)
   - [4.5 Optional Cloudflare Edge Companion (`D1`, Private `R2` Vault, SVG Badges & `428,094`-Entry Explorer)](04-CI-CD-Batch-and-Cloudflare-Companion.md#45-optional-cloudflare-edge-companion)
5. **[05 — Complete A–Z Index (Concepts, CLI Flags, `.env` Vars & All 118 Audit Rule IDs)](05-CLI-Env-and-Rule-Index.md)**
   - [5.1 A–Z Concept & Terminology Index](05-CLI-Env-and-Rule-Index.md#51-az-concept--terminology-index)
   - [5.2 Complete CLI Subcommand & Flag Reference](05-CLI-Env-and-Rule-Index.md#52-complete-cli-subcommand--flag-reference)
   - [5.3 Complete `.env` & Environment Variable Reference](05-CLI-Env-and-Rule-Index.md#53-complete-env--environment-variable-reference)
   - [5.4 Exit Code Reference (`0`–`3`)](05-CLI-Env-and-Rule-Index.md#54-exit-code-reference-03)
   - [5.5 Complete `audit_trail` Rule ID Index (All 118 Deterministic Rules)](05-CLI-Env-and-Rule-Index.md#55-complete-audit_trail-rule-id-index-all-118-deterministic-rules)

---

## System Architecture at a Glance

```mermaid
flowchart LR
    subgraph Inputs["Vulnerability & Target Inputs"]
        A1["CVE / GHSA / CWE / CVSS v3.0-v4.0 / CBS"]
        A2["Bugcrowd VRT (32 CLI Presets / 254 Ledger Leaves)"]
        A3["Scanner Reports (Trivy, Grype, OSV, Dependabot, pip-audit, SARIF)"]
        A4["Target Repo / Monorepo Subpath (AST + CI/CD + Guardrails)"]
    end

    subgraph Engine["Zero-Dependency Δt Core (Python >=3.10 stdlib)"]
        B1["CARVER-V (C, A, R, V, E, Rz) + MT:1-5"]
        B2["Clock & Survival Math (τ_D, τ_A, Δt, ρ, λ_day)"]
        B3["Vendored SSVC Trees (36-Row Coordinator + 72-Row Deployer)"]
    end

    subgraph Fusion["Local-First Δt Fusion Center (SQLite + BYO-LLM)"]
        F1["4-Tier Ledger (company -> app -> repo -> surface)"]
        F2["Step 1: $0 Anti-Gaming CWE/CVSS Prefilter"]
        F3["Step 2: Mandatory BYO-API LLM Proof (.env / Terminal)"]
        F4["Step 3: Deterministic v1 -> v2 Rewrite & Bold Red Alert"]
    end

    Inputs --> Engine
    Engine -->|"text / JSON / Markdown / SARIF 2.1.0"| Out["2D CI Policy Gates & Audit Trail"]
    Engine --> F1 --> F2 --> F3 --> F4
```

---

## Which Command Should I Run?

| Use Case | Command | Network Behavior |
| :--- | :--- | :--- |
| Score one known CVE or GHSA against a repo | `delta-t assess --repo owner/repo --cve CVE-2024-3094` | Queries NVD/OSV/GHSA + FIRST EPSS + CISA KEV (or `--intel-mirror`) |
| Score a brand-new 0-day / pentest bug offline | `delta-t assess --repo . --cwe CWE-89 --cvss "CVSS:4.0/..." --offline` | **100% air-gapped** (`0` packets) |
| Escalate an observed exploit attempt (even if blocked) | `delta-t assess --repo . --cwe CWE-89 --cvss "..." --clock-origin private-discovery --contact-observed --offline` | **100% air-gapped**; forces `Exploitation=active` & collapses $\tau_A$ |
| Score by Bugcrowd VRT priority or ID | `delta-t assess --repo . --vrt idor --exposure internet --offline` | **100% air-gapped** (`0` packets) |
| Append `/MT:<1-5>` onto an existing CVSS pipeline | `delta-t assess --repo . --cwe CWE-78 --cvss 9.8 --mt-only` | **100% air-gapped** when CWE+CVSS supplied |
| Triage an entire Trivy / Grype / Dependabot scan | `delta-t batch --repo . --from trivy.json --fail-on ACT` | Batch EPSS (100 CVEs/call) + KEV (or `--offline`) |
| Collect bug-bounty reports & auto-detect chains | `delta-t ingest ... --fuse-every 5` / `delta-t fuse` / `delta-t ledger` | Local SQLite; calls **only** your configured BYO-API LLM during fusion |

---

## Empirical Validation Summary (`1999–2026`)

- **`428,094` historical CVEs & Bugcrowd VRT leaves (`856,188` dual-posture assessments)** indexed on `deltat.dev` across 28 years (`61,228` CVSS v4.0, `251,550` CVSS v3.1, `43,084` CVSS v3.0, `71,978` CVSS v2.0 `CBS`, and `254` VRT leaves), plus **`451,790`** 2017–2026 census evaluations (`0` parser crashes) and a **`192,879`-CVE `2024-01-01` retrospective time-cohort evaluation** (`475` strictly post-publication KEVs, `30d`/`90d`/`180d` right-censoring-free horizons, CVSS `E:*` stripped, tie-aware expected metrics).
- **Transparent Ablated & Temporal Benchmarks:** See [`benchmarks/README.md`](../../benchmarks/README.md) for side-by-side *With Live Threat Intel* vs. *Structural-Only Ablation* (`--ablate-intel`) and equal-alert-volume `2024-01-01` temporal results.
- **Exact Standards Parity:** `36/36` official CISA SSVC Coordinator v2.0.3 cells, `72/72` CERT/CC Deployer Patch Application Priority v1.0.0 cells, `16/16` CERT/CC Human Impact v1.0.0 cells, and exact FIRST.org CVSS v3.0/v3.1/v4.0 MacroVector scoring.
- **`99.28%` metric-aligned `CVSS v3.1 ↔ v4.0` SSVC parity** across `31,167` dual-scored pairs.
- Explore the live searchable historical ledger: https://deltat.dev
