### **Δt (`delta-t`) Wiki**

* **[Home & Master TOC](Home.md)**
* **[00 — Operational Doctrine & OODA Clock](00-Doctrine-Assumptions-and-OODA-Clock.md)**
  * [What Δt Is & Is Not](00-Doctrine-Assumptions-and-OODA-Clock.md#01-what-δt-is--and-what-it-is-not)
  * [7 Core Assumptions](00-Doctrine-Assumptions-and-OODA-Clock.md#02-seven-core-operational-assumptions-intelligence-realism)
  * [When the Clock Starts ($t_0$)](00-Doctrine-Assumptions-and-OODA-Clock.md#03-when-does-the-ooda-clock-actually-start-t_0-regimes)
  * [`--contact-observed` Examples](00-Doctrine-Assumptions-and-OODA-Clock.md#04-cli--edge-api-examples)
* **[01 — Quickstart Guide](01-Quickstart-Guide.md)**
  * [Install (Zero Deps)](01-Quickstart-Guide.md#11-installation--zero-dependency-guarantee)
  * [Live CVE / GHSA](01-Quickstart-Guide.md#12-live-cve--ghsa-point-and-shoot-assessment)
  * [Bugcrowd VRT & 0-Days](01-Quickstart-Guide.md#13-bugcrowd-vrt--raw-cwe--cvss-triage-0-day--pentest-mode)
  * [Air-Gapped `--offline`](01-Quickstart-Guide.md#14-air-gapped--classified-enclave-mode---offline)
  * [`/MT` Overlay (`--mt-only`)](01-Quickstart-Guide.md#15-drop-in-standalone-mt-cvss-overlay---mt-only)
  * [Batch Scanner Triage](01-Quickstart-Guide.md#16-multi-scanner-batch-triage-delta-t-batch)
  * [Fusion Center Setup](01-Quickstart-Guide.md#17-3-command-fusion-center-setup-ingest--fuse--ledger)
* **[02 — Math & CARVER-V Engine](02-Math-and-CARVER-V-Engine.md)**
  * [Clock Math ($\tau_D, \tau_A, \Delta t, \rho$)](02-Math-and-CARVER-V-Engine.md#21-core-clock-equations)
  * [EPSS Activity Prior ($\lambda_{\text{day}}, \eta$)](02-Math-and-CARVER-V-Engine.md#22-constant-hazard-epss-exploitation-activity-prior--modeled-exposure-reduction)
  * [7 `CARVER-V/MT` Axes](02-Math-and-CARVER-V-Engine.md#24-the-7-axes-of-carver-vmt)
  * [AST Anti-Gaming](02-Math-and-CARVER-V-Engine.md#25-multi-language-ast-code-inspection--anti-gaming-invariants)
  * [CVSS v3/v4 & `CBS`](02-Math-and-CARVER-V-Engine.md#26-cvss-v30--v31--v40-eq1eq6--numeric-cbs-modes)
  * [Vendored SSVC Trees (`36` + `72`)](02-Math-and-CARVER-V-Engine.md#28-vendored-ssvc-trees-36-row-cisa-coordinator--72-row-certcc-deployer)
* **[03 — Fusion Center & BYO-LLM](03-Fusion-Center-and-BYO-LLM.md)**
  * [4-Tier Asset Scope](03-Fusion-Center-and-BYO-LLM.md#32-4-tier-asset-scope-hierarchy-company--app--repo--surface)
  * [3-Step Chain Sandwich](03-Fusion-Center-and-BYO-LLM.md#33-fail-closed-3-step-chain-sandwich)
  * [Endpoint & `.env` Setup](03-Fusion-Center-and-BYO-LLM.md#35-where-all-to-set-your-llm-endpoint--api-key-6-precedence-tiers)
  * [Wire Styles & Proxies](03-Fusion-Center-and-BYO-LLM.md#36-decoupled-wire-styles-openai-chat-openai-responses-anthropic-gemini)
  * [DeepSeek & `--llm-effort`](03-Fusion-Center-and-BYO-LLM.md#37-deepseek-deepseek-chat--deepseek-reasoner--reasoning-effort---llm-effort)
  * [`v1 → v2` Bold Red Alerts](03-Fusion-Center-and-BYO-LLM.md#38-immutable-v1--v2-report-rewrites-bold-red-alerts--webhooks)
* **[04 — CI/CD, Batch & Cloudflare](04-CI-CD-Batch-and-Cloudflare-Companion.md)**
  * [GitHub Action (`action.yml`)](04-CI-CD-Batch-and-Cloudflare-Companion.md#41-reusable-github-action-actionyml-reference)
  * [2D Policy Gates & SARIF](04-CI-CD-Batch-and-Cloudflare-Companion.md#42-2d-policy-gates---fail-on-ssvc----fail-on-tempo-ooda)
  * [Batch & Reachability Pruning](04-CI-CD-Batch-and-Cloudflare-Companion.md#44-multi-scanner-batch-ingestion--devdependency-reachability-pruning)
  * [Cloudflare 428k Observatory](04-CI-CD-Batch-and-Cloudflare-Companion.md#45-optional-cloudflare-edge-companion)
* **[05 — Complete A–Z & 118-Rule Index](05-CLI-Env-and-Rule-Index.md)**
  * [A–Z Concept Index](05-CLI-Env-and-Rule-Index.md#51-az-concept--terminology-index)
  * [All CLI Flags](05-CLI-Env-and-Rule-Index.md#52-complete-cli-subcommand--flag-reference)
  * [All `.env` Variables](05-CLI-Env-and-Rule-Index.md#53-complete-env--environment-variable-reference)
  * [All 118 `audit_trail` IDs](05-CLI-Env-and-Rule-Index.md#55-complete-audit_trail-rule-id-index-all-118-deterministic-rules)
