# 05 — Complete A–Z Index (Concepts, CLI Flags, `.env` Vars & All 118 Audit Rule IDs)

[← CI/CD, Batch & Cloudflare](04-CI-CD-Batch-and-Cloudflare-Companion.md) · [Back to Wiki Home](Home.md)

## Table of Contents
- [5.1 A–Z Concept & Terminology Index](#51-az-concept--terminology-index)
- [5.2 Complete CLI Subcommand & Flag Reference](#52-complete-cli-subcommand--flag-reference)
- [5.3 Complete `.env` & Environment Variable Reference](#53-complete-env--environment-variable-reference)
- [5.4 Exit Code Reference (`0`–`3`)](#54-exit-code-reference-03)
- [5.5 Complete `audit_trail` Rule ID Index (All 118 Deterministic Rules)](#55-complete-audit_trail-rule-id-index-all-118-deterministic-rules)

---

## 5.1 A–Z Concept & Terminology Index

- **Accessibility (`A`, `1–5`):** Target reachability axis combining CVSS `AV`/`PR`/`UI`, `--exposure`, and dependency reachability → [§2.4](02-Math-and-CARVER-V-Engine.md#24-the-7-axes-of-carver-vmt)
- **Air-Gapped Mode (`--offline`):** Disables all outbound network calls; pairs with `--kev-file` → [§1.4](01-Quickstart-Guide.md#14-air-gapped--classified-enclave-mode---offline)
- **Anti-Gaming Invariants:** AST & catalyst rules defeating decoy tests, comment/string spoofing, meme-star inflation, and `Low` coattail chain hitchhiking → [§2.5](02-Math-and-CARVER-V-Engine.md#25-multi-language-ast-code-inspection--anti-gaming-invariants), [§3.4](03-Fusion-Center-and-BYO-LLM.md#34-chain-roles-8-catalyst-transitions--anti-gaming-rules)
- **Asset Archetype (`service` | `library` | `infra` | `cli`):** Auto-detected repository role determining blast-radius (`E`) signals → [§2.4](02-Math-and-CARVER-V-Engine.md#24-the-7-axes-of-carver-vmt)
- **Bold Red Escalation Alert:** ANSI `\033[1;31m` banner / `[!CAUTION]` callout / webhook fired when an LLM-verified `v2` chain worsens risk → [§3.8](03-Fusion-Center-and-BYO-LLM.md#38-immutable-v1--v2-report-rewrites-bold-red-alerts--webhooks)
- **Bugcrowd VRT (`--vrt`):** Native support for `32` built-in CLI presets (`P1`–`P5` tiers + `27` classes/aliases) → [§1.3](01-Quickstart-Guide.md#13-bugcrowd-vrt--raw-cwe--cvss-triage-0-day--pentest-mode), [§2.7](02-Math-and-CARVER-V-Engine.md#27-207-cwe-guardrail-feasibility-catalog--32-bugcrowd-vrt-cli-presets)
- **CARVER-V (`C, A, R, V, E, Rz` + `MT`):** Deterministic 7-axis target-centric vulnerability vector → [§2.4](02-Math-and-CARVER-V-Engine.md#24-the-7-axes-of-carver-vmt)
- **CBS (`CBS:x.x/MT:y`):** Numeric-only CVSS Base Score token that never fabricates unknown CIA metrics → [§1.5](01-Quickstart-Guide.md#15-drop-in-standalone-mt-cvss-overlay---mt-only), [§2.6](02-Math-and-CARVER-V-Engine.md#26-cvss-v30--v31--v40-eq1eq6--numeric-cbs-modes)
- **Chain Roles (`ENTRY_PIVOT`, `GUARD_BYPASS`, `CREDENTIAL_LEAK`, `TERMINAL_SINK`):** Deterministic CWE+CVSS role tags in the Fusion Center → [§3.4](03-Fusion-Center-and-BYO-LLM.md#34-chain-roles-8-catalyst-transitions--anti-gaming-rules)
- **CISA KEV:** Known Exploited Vulnerabilities catalog (`BOD 22-01`), including ransomware campaign velocity floors (`15m`) → [§2.1](02-Math-and-CARVER-V-Engine.md#21-core-clock-equations)
- **CERT/CC Deployer SSVC (`DEFER`, `SCHEDULED`, `OUT-OF-CYCLE`, `IMMEDIATE`):** Official 72-row Deployer Patch Application Priority tree (`--ssvc-role deployer`) paired with the 16-row Human Impact composite (`safety_impact × mission_impact`) → [§2.8](02-Math-and-CARVER-V-Engine.md#28-vendored-ssvc-trees-36-row-cisa-coordinator--72-row-certcc-deployer)
- **CISA SSVC Coordinator (`TRACK`, `TRACK*`, `ATTEND`, `ACT`):** Official 36-row Stakeholder-Specific Vulnerability Categorization tree (`--ssvc-role coordinator`) → [§2.8](02-Math-and-CARVER-V-Engine.md#28-vendored-ssvc-trees-36-row-cisa-coordinator--72-row-certcc-deployer)
- **Clock Origin (`--clock-origin`) & Contact Observed (`--contact-observed`):** Operational $t_0$ OODA clock-start regime (`unknown|defect-introduction|private-discovery|public-disclosure|contact-observed`) and immediate contact escalation (forcing `V=5`, `Rz=5`, SSVC `Exploitation=active` via `operator_contact_observed`, and $\tau_A$ collapse even on blocked/unsuccessful attempts) → [Chapter 00](00-Doctrine-Assumptions-and-OODA-Clock.md)
- **Criticality (`C`, `1–5`):** Mission value, Federal HVA status, safety impact, and AST-verified crown jewels → [§2.4](02-Math-and-CARVER-V-Engine.md#24-the-7-axes-of-carver-vmt)
- **CVSS v4.0 MacroVectors (`EQ1–EQ6`):** Exact FIRST.org equivalence-class scoring engine → [§2.6](02-Math-and-CARVER-V-Engine.md#26-cvss-v30--v31--v40-eq1eq6--numeric-cbs-modes)
- **DeepSeek (`deepseek-chat` / `deepseek-reasoner`):** Dual OpenAI & Anthropic wire-format support with brace-safe `<think>` stripping → [§3.7](03-Fusion-Center-and-BYO-LLM.md#37-deepseek-deepseek-chat--deepseek-reasoner--reasoning-effort---llm-effort)
- **Delta-t ($\Delta t = \tau_A - \tau_D$):** Signed defender-vs-adversary clock margin in minutes → [§2.1](02-Math-and-CARVER-V-Engine.md#21-core-clock-equations)
- **Effect (`E`, `1–5`):** Operational blast radius across services, downstream consumers, or crossed trust boundaries → [§2.4](02-Math-and-CARVER-V-Engine.md#24-the-7-axes-of-carver-vmt)
- **Effort Level (`--llm-effort`):** Unified reasoning control (`auto|none|low|medium|high|max`) across OpenAI, Anthropic, DeepSeek, and Gemini → [§3.7](03-Fusion-Center-and-BYO-LLM.md#37-deepseek-deepseek-chat--deepseek-reasoner--reasoning-effort---llm-effort)
- **EPSS & Hazard Rate ($\lambda_{\text{day}}$):** FIRST.org 30-day population exploitation-activity probability transformed into a constant-hazard prior (not an asset-specific breach probability) → [§2.2](02-Math-and-CARVER-V-Engine.md#22-constant-hazard-epss-exploitation-activity-prior--modeled-exposure-reduction)
- **Eta ($\eta \in [0, 1]$, default `0.80`):** Fractional post-guardrail hazard-reduction factor applied to $\lambda_{\min}$ for $t > \tau_D$ (residual hazard $(1 - \eta)\lambda_{\min}$; default `0.80` modeling assumption, customizable via `--eta` or explicit `--config`) → [§2.2](02-Math-and-CARVER-V-Engine.md#22-constant-hazard-epss-exploitation-activity-prior--modeled-exposure-reduction)
- **Evidence Provenance (`evidence_provenance`: `static_analysis` | `operator_asserted`):** Explicit provenance tag emitted under `standalone_mitigation_tempo.evidence_provenance` distinguishing pure static inspection (`static` → `static_analysis`) from operator-declared elevated tiers (`configured`, `tested`, `operational-measured`, `effectiveness-verified` → `operator_asserted`, not independently verified by `delta-t`) → [§2.1](02-Math-and-CARVER-V-Engine.md#21-core-clock-equations)
- **Fusion Center (`ingest`, `fuse`, `ledger`):** Local SQLite multi-submission ledger and LLM-gated chain synthesizer → [Chapter 03](03-Fusion-Center-and-BYO-LLM.md)
- **Guardrail Classes:** `edge-waf`, `gateway-auth`, `feature-flag`, `iam-egress`, `secret-rotation`, `app-middleware`, `rate-limit`, `code-rebuild-only` → [§2.7](02-Math-and-CARVER-V-Engine.md#27-207-cwe-guardrail-feasibility-catalog--32-bugcrowd-vrt-cli-presets)
- **Mitigation Tempo (`MT:1–5`, $\tau_D$) & `mt_evidence_level`:** Repository speed to ship an 80% containment guardrail (`15m` to `30d`, customizable via `--tau-d-minutes >= 1.0` or explicit descriptor-safe `--config`) paired with canonical 5-tier evidence (`static` | `configured` | `tested` | `operational-measured` | `effectiveness-verified`), explicit `evidence_provenance` (`static_analysis` | `operator_asserted`), optional `--mt-evidence-ref`, and a default `MT:3` (`48h`) safety floor for static evidence under `--fail-on-tempo` (opt-in override via `--allow-static-tempo-gate`) → [§2.1](02-Math-and-CARVER-V-Engine.md#21-core-clock-equations)
- **OODA Status (`INSIDE`, `CONTESTED`, `BEHIND`):** Tempo dominance regime from $\rho = \tau_A / \tau_D$ → [§2.1](02-Math-and-CARVER-V-Engine.md#21-core-clock-equations)
- **Pre-Exploit Tempo Deficit & Sensitivity Band (`tempo_band`):** Deterministic telemetry-completeness spread (`±25%/40%/60%`) plus secondary `readiness_advisory` for reachable `MT:1–2` repos that are `TRACK` today but `BEHIND` once a PoC drops → [§2.3](02-Math-and-CARVER-V-Engine.md#23-deterministic-sensitivity-bands-tempo_band--pre-exploit-tempo-deficit)
- **Reachability Pruning:** Automatic `devDependency` and unimported package dampening in `delta-t batch` → [§4.4](04-CI-CD-Batch-and-Cloudflare-Companion.md#44-multi-scanner-batch-ingestion--devdependency-reachability-pruning)
- **Recognizability (`Rz`, `1–5`):** Machine/scanner/LLM discoverability of the target flaw → [§2.4](02-Math-and-CARVER-V-Engine.md#24-the-7-axes-of-carver-vmt)
- **Recuperability (`R`, `1–5`):** Irreversibility of compromise (`5` = key burn/exfil; `1` = stateless restart) → [§2.4](02-Math-and-CARVER-V-Engine.md#24-the-7-axes-of-carver-vmt)
- **Rho ($\rho = \tau_A / \tau_D$):** Dimensionless OODA dominance ratio → [§2.1](02-Math-and-CARVER-V-Engine.md#21-core-clock-equations)
- **SARIF v2.1.0 (`--sarif-out`):** Static Analysis Results Interchange Format output for GitHub Code Scanning → [§4.3](04-CI-CD-Batch-and-Cloudflare-Companion.md#43-sarif-v210--github-code-scanning-integration)
- **Vulnerability (`V`, `1–5`):** Technical weaponization speed from CWE, CVSS complexity/automatability, EPSS, KEV, and PoC → [§2.4](02-Math-and-CARVER-V-Engine.md#24-the-7-axes-of-carver-vmt)
- **Wire Styles (`--llm-style`):** Decoupled HTTP payload formats (`openai-chat`, `openai-responses`, `anthropic`, `gemini`) → [§3.6](03-Fusion-Center-and-BYO-LLM.md#36-decoupled-wire-styles-openai-chat-openai-responses-anthropic-gemini)

---

## 5.2 Complete CLI Subcommand & Flag Reference

### Common Assessment Flags (`assess`, `batch`, `ingest`)
| Flag | Values / Type | Description |
| :--- | :--- | :--- |
| `--repo` | `owner/repo` \| URL \| path | Target repository or endpoint URL |
| `--path` | subpath | Scope code/crown-jewel inspection to a monorepo directory |
| `--cve` / `--ghsa` | ID | Live CVE or GHSA advisory enrichment |
| `--vrt` | `P1..P5` \| VRT ID | Bugcrowd VRT priority or taxonomy alias (`idor`, `sqli`, `ssrf`, ...) |
| `--cwe` | `CWE-89[,CWE-20]` | Single or comma-separated multi-CWE composite |
| `--cvss` | vector \| float | CVSS v3.0 / v3.1 / v4.0 vector string or numeric Base Score (`CBS`) |
| `--asset-type` | `auto\|service\|library\|infra\|cli` | Override auto-detected asset archetype |
| `--package` | `ecosystem:name` | Package registry override (`pypi:requests`, `npm:lodash`, `cargo:serde`) |
| `--exposure` | `auto\|internet\|auth-internet\|internal\|airgapped` | Runtime network exposure posture |
| `--mission-tier` | `auto\|hvasset\|prod\|internal\|sandbox` | Asset mission criticality (`hvasset` = Federal HVA / FISMA High) |
| `--data` | `auto\|secrets-pii\|regulated\|standard\|public` | Data classification processed by target |
| `--epss` | `0.0..1.0` | Explicit FIRST EPSS 30-day probability override |
| `--kev` / `--ransomware` | flag | Confirm CISA KEV listing / KEV ransomware campaign use |
| `--poc` / `--waf` / `--no-waf` | flag | Confirm public/verified PoC / confirm edge WAF or feature-flag guardrail (`configured`) / explicitly deny WAF guardrail credit |
| `--contact-observed` | flag | Assert an observed exploit attempt in local/perimeter telemetry (even if blocked/unsuccessful); forces `V=5`, `Rz=5`, SSVC `Exploitation=active` (`operator_contact_observed`), and collapses $\tau_A$ (`assess`, `batch`, `manual`) |
| `--clock-origin` | `unknown\|defect-introduction\|private-discovery\|public-disclosure\|contact-observed` | Record when the defender's OODA clock started (`contact-observed` implies `--contact-observed`; `assess`, `batch`, `manual`) |
| `--ssvc-role` | `coordinator\|deployer` | Select vendored 36-row CISA Coordinator (default) or 72-row CERT/CC Deployer tree (explicit CLI flag overrides `--config`) |
| `--safety-impact` | `auto\|none\|negligible\|minor\|marginal\|major\|critical\|catastrophic` | Explicit Safety Impact input for CERT/CC Deployer Human Impact composite |
| `--mission-impact` | `auto\|degraded\|mef_support_crippled\|mef_failure\|mission_failure` | Explicit Mission Impact input for CERT/CC Deployer Human Impact composite (`assess` & `batch`) |
| `--ssvc-exposure` | `auto\|small\|controlled\|open` | Explicit System Exposure override for CERT/CC Deployer tree |
| `--strict-ssvc` | flag | Fail closed in Deployer mode if `safety_impact` or `mission_impact` relies on unverified `auto` defaults (`assess` & `batch`) |
| `--tau-d-minutes` | float (`1.0..525600.0`) | Measured org defender containment latency in minutes (`operational-measured` when backed by `--mt-evidence-ref`, else `configured`) |
| `--mt-evidence-level` | `static\|configured\|tested\|operational-measured\|effectiveness-verified` | Explicit canonical 5-tier Mitigation Tempo evidence tag (`static` → `evidence_provenance: "static_analysis"`; all higher tiers → `evidence_provenance: "operator_asserted"`; `effectiveness-verified` requires explicit `--eta` + `--mt-evidence-ref`) |
| `--mt-evidence-ref` | string (`<= 256` chars) | Evidence artifact reference (runbook, ticket, benchmark ID) supporting `operational-measured` or `effectiveness-verified` (`assess` & `batch`) |
| `--eta` | float (`0.0..1.0`) | Explicit post-guardrail hazard-reduction factor $\eta$ (default assumed `0.80`; required for `effectiveness-verified`, `assess` & `batch`) |
| `--config` | file path | Explicit opt-in `.delta-t.toml` config path loaded via descriptor-safe `O_NOFOLLOW` + `fstat` regular-file checks (**never** auto-loaded from untrusted scanned repos; explicit CLI flags always take precedence) |
| `--kev-file` | file path | Local CISA KEV JSON catalog for `--offline` enclaves |
| `--intel-mirror` | base URL | Opt-in Cloudflare D1 mirror URL for 1-round-trip KEV+EPSS lookup |
| `--telemetry` | flag (`assess` only) | Opt-in anonymous zero-PII CWE/MT calibration ping (off by default) |
| `--offline` / `--no-cache` | flag | Air-gapped zero-network mode / bypass `~/.cache/delta-t` |
| `--mt-overlay-mode` | `hybrid\|prefix\|compat` | Numeric `CBS` `/MT` token format (`assess` & `batch`) |
| `--cvss-version` | `3.0\|3.1\|4.0` | Prefix version used only in `compat` mode (`assess` & `batch`) |
| `--mt-only` | flag (`assess` only) | Output standalone Mitigation Tempo overlay only |
| `--format` / `--json` | `text\|json\|sarif\|markdown` | Output renderer (`ingest`/`fuse`/`ledger` support `text\|json\|markdown`) |
| `--sarif-out` / `--vex-out` / `--html-out` | file path | Write SARIF v2.1.0, OpenVEX v0.2.0 (`assess` & `batch`), or HTML report (`batch`) alongside stdout |
| `--fail-on` | `ACT\|ATTEND\|TRACK*\|TRACK\|IMMEDIATE\|OUT-OF-CYCLE\|SCHEDULED\|DEFER` | Exit `2` if Coordinator or Deployer SSVC meets or exceeds threshold (`assess` & `batch`) |
| `--fail-on-tempo` | `BEHIND\|CONTESTED` | Exit `2` if OODA tempo status meets or exceeds threshold (`assess` & `batch`; caps `evidence_level == "static"` at `MT:3` / `48h` by default) |
| `--allow-static-tempo-gate` | flag | Opt-in (`assess` & `batch`): allow unverified static-only repo evidence (`MT:4`–`5`) to satisfy `--fail-on-tempo` without operator confirmation (`--waf` / `--tau-d-minutes` / `--config`) |
| `--no-banner` | flag | Suppress centered `Δt` ASCII startup banner |

### Batch-Only Flag (`delta-t batch`)
- `--from` / `--input <path>`: Path to Trivy, Grype, OSV-Scanner, Dependabot, `pip-audit`, SARIF v2.1.0, JSONL, or CVE list file.

### Manual-Only Flags (`delta-t manual`)
- `-C`, `-A`, `-R`, `-V`, `-E`, `-Rz`, `-MT` (each required integer `1..5`), plus `--epss`, `--kev`, `--poc`, `--contact-observed`, `--clock-origin`, `--json`, `--no-banner`.

### Fusion Center Flags (`delta-t ingest`, `delta-t fuse`, `delta-t ledger`)
| Flag | Subcommands | Description |
| :--- | :---: | :--- |
| `--db <path>` | `ingest`, `fuse`, `ledger` | SQLite ledger path (default: `~/.local/share/delta-t/fusion.db`) |
| `--from-advisory <md>` | `ingest` | Parse CWE, CVSS, VRT, repo, surface, title, and summary from Markdown advisory |
| `--from-scanner <file>` | `ingest` | Batch-ingest an entire Trivy, Grype, OSV-Scanner, Dependabot, `pip-audit`, SARIF, CycloneDX/SPDX SBOM, or CVE list report into the Fusion Center |
| `--strip-chains` | `ingest` | Strip pre-written `Exploit Chain` sections from `--from-advisory` (blind triage) |
| `--id <sub_id>` | `ingest`, `ledger` | Custom submission ID on `ingest`; full revision audit inspection on `ledger` |
| `--external-ref <ref>` | `ingest` | External bug-bounty / PR / ticket identifier |
| `--company`, `--app`, `--surface` | `ingest`, `ledger` | Hierarchical scope tags (`ledger` filters by `--company`, `--app`, `--repo`) |
| `--title`, `--summary` | `ingest` | Submission title and technical description |
| `--fuse-every <N>` | `ingest` | Trigger auto-fusion every `N` submissions in `--fuse-scope` (default `5`; `0` = off) |
| `--fuse-scope` / `--scope-level` | `ingest` / `fuse` | Scope level: `surface` · `repo` (default) · `app` · `company` |
| `--scope <val>` | `fuse` | Target scope value (e.g. `anthropics/scone-bench`); omit to fuse all repos |
| `--llm` | `ingest`, `fuse` | `auto` (default) · `anthropic` · `openai` · `deepseek` · `gemini` · `ollama` · `custom` · `none` |
| `--llm-url <url>` | `ingest`, `fuse` | Custom endpoint or base URL override for any provider/proxy |
| `--llm-style` | `ingest`, `fuse` | `auto` · `openai-chat` · `openai-responses` · `anthropic` · `gemini` |
| `--llm-model <name>` | `ingest`, `fuse` | Model name override (e.g. `deepseek-reasoner`, `claude-sonnet-4-20250514`, `gpt-4o`) |
| `--llm-effort` | `ingest`, `fuse` | `auto` · `none` · `low` · `medium` · `high` · `max` |
| `--llm-max-tokens <int>` | `ingest`, `fuse` | Max output tokens override |
| `--llm-temperature <float>` | `ingest`, `fuse` | Sampling temperature override |
| `--llm-timeout <sec>` | `ingest`, `fuse` | HTTP timeout in seconds for LLM verification calls |
| `--env-file <path>` | `ingest`, `fuse` | Explicit `.env` path override |
| `--non-interactive` | `ingest`, `fuse` | Never prompt on TTY when LLM credentials are missing |
| `--report-dir <dir>` | `ingest`, `fuse` | Write `.v1.json` and `.v2.json` report files to disk |
| `--notify-webhook <url>` | `ingest`, `fuse` | Send `#EF4444` escalation payload to Slack/Discord/Teams/generic webhook |
| `--fail-on-escalation` | `ingest`, `fuse` | Exit `3` when an LLM-verified chain rewrites a report to `v2+` with worsened risk |
| `--escalated-only` | `ledger` | Filter ledger view to submissions rewritten to `v2+` |
| `--export-html <file>` | `ledger` | Export a self-contained dark-mode Executive HTML Fusion Dossier with inline SVG `Δt` scatter plots |
| `--color` | `ingest`, `fuse`, `ledger` | `always` (default) · `auto` · `never` for ANSI Bold Red escalation alerts |

---

## 5.3 Complete `.env` & Environment Variable Reference

| Variable | Purpose |
| :--- | :--- |
| `DELTA_T_LLM_PROVIDER` | Default provider (`auto`, `anthropic`, `openai`, `deepseek`, `gemini`, `ollama`, `custom`, `none`) |
| `DELTA_T_LLM_STYLE` | Decoupled wire protocol (`auto`, `openai-chat`, `openai-responses`, `anthropic`, `gemini`) |
| `DELTA_T_LLM_URL` | Endpoint or base URL override across any provider or corporate AI gateway |
| `DELTA_T_LLM_API_KEY` | Generic Bearer / API key for custom endpoints or proxies |
| `ANTHROPIC_API_KEY` | Anthropic Messages API key |
| `OPENAI_API_KEY` | OpenAI Chat / Responses API key |
| `DEEPSEEK_API_KEY` | DeepSeek API key (`api.deepseek.com` OpenAI or Anthropic format) |
| `GEMINI_API_KEY` / `GOOGLE_API_KEY` | Google Gemini API key (sent via `x-goog-api-key` header) |
| `OLLAMA_HOST` | Local Ollama server base URL (e.g. `http://localhost:11434`) |
| `DELTA_T_LLM_MODEL` | Default model override |
| `DELTA_T_LLM_EFFORT` | Reasoning effort (`auto`, `none`, `low`, `medium`, `high`, `max`) |
| `DELTA_T_LLM_MAX_TOKENS` | Max completion/output tokens override |
| `DELTA_T_LLM_TEMPERATURE` | Sampling temperature (default `0.0`; auto-omitted when thinking requires) |
| `DELTA_T_LLM_TIMEOUT` | HTTP request timeout in seconds (default `30`; auto-raised to `60` for reasoners) |
| `DELTA_T_LLM_HEADERS` | JSON object of extra HTTP headers (e.g. `'{"cf-aig-authorization":"Bearer ..."}'`) |
| `DELTA_T_MIN_CHAIN_CONFIDENCE` | Minimum LLM confidence in `[0.0, 1.0]` required to commit a `v2` chain (default `0.75`) |
| `DELTA_T_NOTIFY_WEBHOOK` | Default webhook URL for Bold Red `v2` escalation notifications |
| `GITHUB_TOKEN` / `NVD_API_KEY` | Optional tokens used by `delta-t assess` / `batch` live advisory enrichment |
| `XDG_DATA_HOME` / `NO_COLOR` | Base path override for `delta-t/fusion.db` / disable ANSI color when `--color auto` |

---

## 5.4 Exit Code Reference (`0`–`3`)

| Exit Code | Meaning |
| :---: | :--- |
| **`0`** | Assessment / ingestion / fusion succeeded with no breached policy gates |
| **`1`** | Invalid CLI arguments, malformed CVSS/EPSS/VRT input, or unreadable file |
| **`2`** | Breached `--fail-on` (CISA SSVC threshold) or `--fail-on-tempo` (OODA tempo gate) |
| **`3`** | Breached `--fail-on-escalation` (Fusion Center `v1 → v2+` chain worsened risk posture) |

---

## 5.5 Complete `audit_trail` Rule ID Index (All 118 Deterministic Rules)

Every `delta-t` JSON report records exact rule firings under `audit_trail` (`16 C + 14 A + 12 R + 13 V + 14 E + 8 Rz + 21 MT + 12 SSVC + 8 FUSION = 118` unique deterministic rule IDs):

### `C` — Criticality (`16` Rules)
`C-BASE` (baseline `2`), `C-CROWN` (AST-verified auth/kms/billing/iam/pii crown jewels `floor=3..5`), `C-DATA-PII` (`secrets-pii` `set=5`), `C-DATA-REG` (`regulated` `floor=4`), `C-HVA` (Federal HVA `set=5`), `C-INT` (internal operational tier `set=3`), `C-LIB-REACH` (library downstream forks/14d clones `floor=4`), `C-PROD` (production tier `set=4`), `C-PUB-LIB` (public library `floor=3`), `C-REG-HIGH` (`>= 1M` 30d registry downloads `floor=5`), `C-REG-MED` (`>= 50k` 30d downloads `floor=4`), `C-SAFETY` (`CVSS v4.0` physical/safety impact `set=5`), `C-SAFETY-OVERRIDE` (physical safety overrides sandbox cap `set=5`), `C-SAMPLE-REPO-DAMPEN` (sample/cookbook/demo repo dampened to `cap=3` when `mission_tier=auto`), `C-SANDBOX` (sandbox tier `set=1`), `C-SANDBOX-PII` (secrets/PII reported in sandbox `cap=2`).

### `A` — Accessibility (`14` Rules)
`A-CBS-EST` (numeric `CBS` exposure fallback `base=2..4`), `A-CVSS-AV` (base Attack Vector `N:5/A:3/L:2/P:1`), `A-CVSS-PRH` (`PR:H` `-1`), `A-CVSS-PRL-UI` (`PR:L` + active/required `UI:R/A` compound barrier `-1`), `A-CVSS-UI` (`UI:R/A` `-1`), `A-CVSS-UIP` (passive `CVSS v4.0 UI:P` `-1`), `A-DEV-DEP-ONLY` (`devDependency`/test-only import `cap=2`), `A-EXP-AIRGAP` (air-gapped enclave `set=1`), `A-EXP-AUTH` (authenticated internet `cap=4`), `A-EXP-INET` (internet ingress `verified` for full CVSS or `floor=5` for numeric CBS), `A-EXP-INT` (internal segmented network `cap=3`), `A-INV-ADJ` (`AV:A` hard `cap=3` even on internet host), `A-INV-LOCAL` (`AV:L` `cap=2` / `AV:P` `cap=1` even on internet host), `A-PKG-UNIMPORTED` (unimported runtime dependency `-1 (cap=3)`).

### `R` — Recuperability (`12` Rules)
`R-CBS-PRESERVE` (numeric `CBS` preserves CWE DoS vs exfil floor `no-change`), `R-CVSS-AVAIL` (Availability-only DoS `cap=2`), `R-CVSS-CH` (`C:H` irreversible exfil `floor=4`), `R-CVSS-CIH` (`C:H`+`I:H` full compromise `floor=5`), `R-CVSS-LOW-CIA` (`Low`-only CIA `cap=3`), `R-CVSS-LOW-NOCONF` (`Low` non-confidentiality `cap=2`), `R-CVSS-ZERO` (zero CIA impact `set=1`), `R-CVSS4-RA` (`R:A` automatic recovery `cap=2`), `R-CVSS4-RI` (`R:I` irrecoverable `set=5`), `R-CVSS4-RU` (`R:U` user-assisted recovery `floor=3`), `R-CWE` (CWE recuperability prior), `R-DATA-PII` (`secrets-pii` credential/data rotation `set=5`).

### `V` — Vulnerability (`13` Rules)
`V-ACTIVE` (CISA KEV or `CVSS E:A` `set=5`), `V-CONTACT-OBSERVED` (operator-observed exploit attempt in local/perimeter telemetry — even if blocked/unsuccessful — `set=5`), `V-CVSS-COMPLEX` (`AC:H` or `AT:P` `-1`), `V-CVSS-ZERO` (zero CIA `set=1`), `V-CVSS4-AUN` (`AU:N` non-automatable `-1`), `V-CVSS4-AUY` (`AU:Y` automatable `floor=5`), `V-CWE` (CWE weaponization prior), `V-EPSS-ELEV` (`EPSS >= 0.15` `floor=4`), `V-EPSS-HIGH` (`EPSS >= 0.50` `floor=5`), `V-EPSS-LOW` (`EPSS < 0.01` without KEV/PoC/contact `-1`), `V-EPSS-PCT95` (`>= 95th` EPSS percentile & `>= 0.03` `floor=4`), `V-KEV-RANSOMWARE` (confirmed ransomware KEV `set=5` + `15m` velocity cap), `V-POC` (verified PoC `floor=3/4/5`).

### `E` — Effect (`14` Rules)
`E-CVSS-LOW-CIA` (`Low`-only CIA `cap=3`), `E-CVSS-ZERO` (zero CIA `set=1`), `E-CWE` (CWE blast-radius prior), `E-DEV-DEP-ONLY` (`devDependency`-only `cap=2`), `E-HVA` (Federal HVA blast radius `floor=4/5`), `E-PROD-DATA` (`prod` w/ regulated or secrets-pii `floor=4`), `E-REG-HIGH` (`>= 1M` 30d library downloads `floor=5`), `E-REG-MED` (`>= 50k` 30d downloads `floor=4`), `E-SAFETY` (physical/safety impact `set=5`), `E-SANDBOX` (sandbox blast radius `cap=2`, or `cap=3` w/ secrets-pii), `E-SCOPE` (high-impact `S:C` or `SC/SI/SA:H` cross-boundary `floor=5`), `E-SUB-LOW` (low subsequent-system impact `+1 (max 4)`), `E-SUPPLY-HIGH` (high clone/fork fan-out without verified registry downloads `floor=4`), `E-SUPPLY-MED` (moderate clone/fork fan-out `floor=3`).

### `RZ` — Recognizability (`8` Rules)
`RZ-CONTACT-OBSERVED` (operator-observed exploit attempt confirms active targeting `set=5`), `RZ-CWE` (CWE scanner/LLM discoverability prior), `RZ-FEED` (public KEV or `EPSS >= 0.30` threat-feed indexing `set=5`), `RZ-PRIVATE` (private repo `-1`), `RZ-PUBLIC` (public source repo `floor=4`), `RZ-RANSOMWARE` (active ransomware campaign KEV `set=5`), `RZ-TRAFFIC` (high public clone/view/download velocity `set=5`), `RZ-VIS-UNK` (offline/local unknown visibility `no-change`).

### `MT` — Mitigation Tempo (`21` Rules)
`MT-BASE` (baseline `2`), `MT-CAP-MEM` (memory-safety CWE `cap=3` without explicit `--waf`), `MT-CAP-REBUILD` (`code-rebuild-only` CWE without verified compatible guardrail `cap=3`), `MT-CD` (automated CD/release pipeline `verified`), `MT-CI-NO-TESTS` (CI workflow present without verified test runner `+0`), `MT-CI-TESTS` (verified CI test execution `+1`), `MT-COLD` (`> 180d` dormant repo `-1`), `MT-CONFIG-LADDER` (custom `--config` `tau_d_ladder` anchor override), `MT-CVSS4-REH` (`CVSS v4.0 RE:H` high response effort `cap=3`), `MT-EVIDENCE-DECLARED` (operator-declared `--mt-evidence-level`), `MT-EVIDENCE-MEASURED` (timing override backed by `--mt-evidence-ref` → `operational-measured`), `MT-EVIDENCE-STATIC-CAP` (pure static repo inspection + generic CI tests capped at `evidence=static`), `MT-EVIDENCE-UNREFERENCED` (`operational-measured` declared without `--mt-evidence-ref`), `MT-GUARD-MISMATCH` (detected guardrails incompatible with this CWE `+0`), `MT-GUARDRAIL` (verified CWE-compatible guardrail `+1`), `MT-OPERATIONAL-TAU-D` (explicit `--tau-d-minutes` / `--config` latency override), `MT-RECENCY-UNK` (offline/unavailable push recency `+0`), `MT-TAU-D-OPERATOR-ESTIMATE` (unreferenced timing override treated as `evidence=configured`), `MT-TESTS` (AST-/comment-stripped verified test suite `+1`), `MT-WAF-OVERRIDE` (explicit `--waf` declared), `MT-WARM` (active commit pipeline `<= 14d` `verified`).

### `SSVC` — Provenance & Decision-Point Rules (`12` Rules)
`SSVC-EXP-AV-INFERRED` (`exposure=auto` CVSS `AV` fallback), `SSVC-EXP-CONTACT-OBSERVED` (operator-observed exploit attempt forces `Exploitation=active` via `operator_contact_observed`), `SSVC-EXP-CTRL` (`exposure=internal` → `controlled`), `SSVC-EXP-EPSS-INFERRED` (EPSS threshold prior inferred Exploitation), `SSVC-EXP-EXPLICIT` (explicit `--ssvc-exposure`), `SSVC-EXP-OPEN` (`exposure=internet|auth-internet` or fallback → `open`), `SSVC-EXP-SMALL` (`exposure=airgapped` → `small`), `SSVC-HI-COMPOSITE` (16-row CERT/CC Human Impact composite `SI × MI`), `SSVC-MI-EXPLICIT` (explicit `--mission-impact`), `SSVC-SI-CVSS4` (CVSS v4.0 safety indicator mapped to `SI=critical`), `SSVC-SI-DEFAULT` (unverified default `SI=negligible`), `SSVC-SI-EXPLICIT` (explicit `--safety-impact`).

### `FUSION` — Exploit-Chain Catalyst Rules (`8` Rules)
`CHAIN-BYPASS-TO-LEAK`, `CHAIN-BYPASS-TO-SINK`, `CHAIN-LEAK-TO-BYPASS`, `CHAIN-LEAK-TO-SINK`, `CHAIN-MULTI-BYPASS`, `CHAIN-PIVOT-TO-BYPASS`, `CHAIN-PIVOT-TO-LEAK`, `CHAIN-PIVOT-TO-SINK`.
