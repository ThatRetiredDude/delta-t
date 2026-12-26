### **Δt (`delta-t`) Wiki**

* **[Home & Master TOC](Home)**
* **[01 — Quickstart Guide](01-Quickstart-Guide)**
  * [Install (Zero Deps)](01-Quickstart-Guide#11-installation--zero-dependency-guarantee)
  * [Live CVE / GHSA](01-Quickstart-Guide#12-live-cve--ghsa-point-and-shoot-assessment)
  * [Bugcrowd VRT & 0-Days](01-Quickstart-Guide#13-bugcrowd-vrt--raw-cwe--cvss-triage-0-day--pentest-mode)
  * [Air-Gapped `--offline`](01-Quickstart-Guide#14-air-gapped--classified-enclave-mode---offline)
  * [`/MT` Overlay (`--mt-only`)](01-Quickstart-Guide#15-drop-in-standalone-mt-cvss-overlay---mt-only)
  * [Batch Scanner Triage](01-Quickstart-Guide#16-multi-scanner-batch-triage-delta-t-batch)
  * [Fusion Center Setup](01-Quickstart-Guide#17-3-command-fusion-center-setup-ingest--fuse--ledger)
* **[02 — Math & CARVER-V Engine](02-Math-and-CARVER-V-Engine)**
  * [Clock Math ($\tau_D, \tau_A, \Delta t, \rho$)](02-Math-and-CARVER-V-Engine#21-core-clock-equations)
  * [EPSS Hazard ($\lambda_{\text{day}}, \eta$)](02-Math-and-CARVER-V-Engine#22-epss-survival-hazard--14-day-guardrail-risk-reduction)
  * [7 `CARVER-V/MT` Axes](02-Math-and-CARVER-V-Engine#24-the-7-axes-of-carver-vmt)
  * [AST Anti-Gaming](02-Math-and-CARVER-V-Engine#25-multi-language-ast-code-inspection--anti-gaming-invariants)
  * [CVSS v3/v4 & `CBS`](02-Math-and-CARVER-V-Engine#26-cvss-v30--v31--v40-eq1eq6--numeric-cbs-modes)
  * [36-Row CISA SSVC Tree](02-Math-and-CARVER-V-Engine#28-official-36-row-4-factor-cisa-ssvc-decision-tree)
* **[03 — Fusion Center & BYO-LLM](03-Fusion-Center-and-BYO-LLM)**
  * [4-Tier Asset Scope](03-Fusion-Center-and-BYO-LLM#32-4-tier-asset-scope-hierarchy-company--app--repo--surface)
  * [3-Step Chain Sandwich](03-Fusion-Center-and-BYO-LLM#33-fail-closed-3-step-chain-sandwich)
  * [Endpoint & `.env` Setup](03-Fusion-Center-and-BYO-LLM#35-where-all-to-set-your-llm-endpoint--api-key-6-precedence-tiers)
  * [Wire Styles & Proxies](03-Fusion-Center-and-BYO-LLM#36-decoupled-wire-styles-openai-chat-openai-responses-anthropic-gemini)
  * [DeepSeek & `--llm-effort`](03-Fusion-Center-and-BYO-LLM#37-deepseek-deepseek-chat--deepseek-reasoner--reasoning-effort---llm-effort)
  * [`v1 → v2` Bold Red Alerts](03-Fusion-Center-and-BYO-LLM#38-immutable-v1--v2-report-rewrites-bold-red-alerts--webhooks)
* **[04 — CI/CD, Batch & Cloudflare](04-CI-CD-Batch-and-Cloudflare-Companion)**
  * [GitHub Action (`action.yml`)](04-CI-CD-Batch-and-Cloudflare-Companion#41-reusable-github-action-actionyml-reference)
  * [2D Policy Gates & SARIF](04-CI-CD-Batch-and-Cloudflare-Companion#42-2d-policy-gates---fail-on-ssvc----fail-on-tempo-ooda)
  * [Reachability Pruning](04-CI-CD-Batch-and-Cloudflare-Companion#44-multi-scanner-batch-ingestion--devdependency-reachability-pruning)
  * [Cloudflare 428k Explorer](04-CI-CD-Batch-and-Cloudflare-Companion#45-optional-cloudflare-edge-companion)
* **[05 — Complete A–Z & Rule Index](05-CLI-Env-and-Rule-Index)**
  * [A–Z Concept Index](05-CLI-Env-and-Rule-Index#51-az-concept--terminology-index)
  * [All CLI Flags](05-CLI-Env-and-Rule-Index#52-complete-cli-subcommand--flag-reference)
  * [All `.env` Variables](05-CLI-Env-and-Rule-Index#53-complete-env--environment-variable-reference)
  * [All 96 `audit_trail` IDs](05-CLI-Env-and-Rule-Index#55-complete-audit_trail-rule-id-index-all-96-deterministic-rules)
