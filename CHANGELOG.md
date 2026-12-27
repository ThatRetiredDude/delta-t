# Changelog

All notable changes to `delta-t` are documented in this file.
The project is currently pre-beta (`0.x.y`). Breaking changes within pre-1.0 releases are explicitly called out below.

---

## [0.4.4] - 2026-12-27

### Operational Doctrine & OODA Clock-Start ($t_0$) Framework
- **Operational Doctrine (`DOCTRINE.md`, `docs/wiki/00-Doctrine-Assumptions-and-OODA-Clock.md`, `README.md`, `SPEC.md`):** Explicitly states what `Δt` is (a loose military-planning / OODA-tempo framework and proof of concept — use all, part, or none of it) and what it is not (not a crystal ball, not a replacement for security engineering, and never an excuse to hide known risk behind triage queues). Documents seven core intelligence-realism assumptions (absence of evidence ≠ evidence of absence, unknown ≠ undiscovered, capability stockpiling / "don't burn it", silent chaining, 80% containment now > 100% fix too late, static files ≠ combat readiness, triage sequences execution rather than delay) and the 4-stage **$t_0$ OODA Clock-Start** doctrine including the **"Unsuccessful Attack = Contact"** principle.

### Operational Contact & Clock-Origin Hooks (Python Core, CLI, Action, Schema & Cloudflare Edge)
- **`--contact-observed` & `--clock-origin` (`src/delta_t/{model.py,calculator.py,batch.py,cli.py,sarif.py}`, `action.yml`, `scripts/run_action.py`, `schemas/carver-v-1.0.schema.json`):**
  - Added canonical `CLOCK_ORIGIN_VALUES` (`unknown`, `defect-introduction`, `private-discovery`, `public-disclosure`, `contact-observed`) and fail-closed `normalize_clock_origin()`.
  - Passing `--contact-observed` (or `--clock-origin contact-observed`) asserts an observed exploit attempt in local/perimeter telemetry (even if blocked/unsuccessful): immediately floors `V = 5` (`V-CONTACT-OBSERVED`) and `Rz = 5` (`RZ-CONTACT-OBSERVED`), forces SSVC `Exploitation = active` with `exploitation_source = "operator_contact_observed"` (`SSVC-EXP-CONTACT-OBSERVED`, honored cleanly under `--strict-ssvc`), tags SARIF with `ooda/contact-observed`, and collapses $\tau_A$ (`<= 15m` for $A \ge 4$, `<= 30m` for $A = 3$, `<= 60m` for $A \le 2$) while preserving the exact `18 τ_A / 86 Δt` discrete cardinality.
  - Pairing e.g. `--clock-origin private-discovery --contact-observed` preserves initial discovery timing alongside active contact; conflicting `clock_origin="contact-observed"` + `contact_observed=False` fails closed (`ValueError` / HTTP 400).
- **Cloudflare Edge Companion & Generator Parity (`scripts/sync_engine_data.py`, `cloudflare-companion/src/{engine_data.mjs,worker.mjs}`, `tests/test_v044_contact_and_doctrine.py`):** Exported `CLOCK_ORIGIN_VALUES` via `sync_engine_data.py`, added strict `contact_observed` and `clock_origin` support (HTTP 400 on invalid or conflicting inputs) with exact Python↔Edge scoring parity, and added comprehensive unit, Draft 2020-12 schema, isolated Action, and Node Edge regression tests.

---

## [0.4.3] - 2026-12-27

### Security Fixes (P0 / P1)
- **Eliminated GitHub Action CWD Module-Shadowing RCE (`action.yml`, `scripts/run_action.py`, `tests/test_v043_action_security.py`):** Extracted the inline `python3 - <<'PYEOF'` heredoc out of `action.yml` into `scripts/run_action.py` executed with `python3 -S "${GITHUB_ACTION_PATH}/scripts/run_action.py"` (skipping `site` / `sitecustomize.py`, never adding the checked-out PR workspace CWD to `sys.path`, and stripping CWD defensively using only built-ins before `import os`). Verified against a hostile checkout containing `delta_t/__init__.py`, `json.py`, `os.py`, and `sitecustomize.py` across Python 3.10–3.15. *(Users pinning `action.yml` on `0.2.0`–`0.4.2` should update to `v0.4.3` / updated `v0` tag.)*
- **Action `config` Trust Guard (`scripts/run_action.py`, `action.yml`):** Refuses `config` paths resolving inside the scanned target repository / `GITHUB_WORKSPACE` (including symlinks) fail-closed unless `trust-repo-config: "true"` is explicitly opted in.
- **Static-Evidence Floor for `--fail-on-tempo` Gates (`src/delta_t/model.py`, `cli.py`, `scripts/run_action.py`, `tests/test_v043_tempo_gate_and_config.py`):** Added `evaluate_tempo_gate_status()` capping unverified `evidence_level == "static"` findings at `MT:3` (`2,880m` / `48h`) when evaluating `--fail-on-tempo` CI gates so planted static repo files (`ci.yml` + trivial test + un-deployed `modsecurity.conf`) cannot turn a failing `BEHIND` gate into a pass. Added explicit `--allow-static-tempo-gate` CLI flag and `allow-static-tempo-gate` Action input for opt-in.
- **Descriptor-Based `O_NOFOLLOW` Config Loading (`src/delta_t/config.py`):** Hardened `load_delta_t_config()` with `os.open(..., O_RDONLY | O_NOFOLLOW | O_NONBLOCK)` + `os.fstat(fd)` + bounded `os.fdopen(fd, "rb")` read to eliminate check-then-read symlink/FIFO TOCTOU races.

### Cloudflare Edge Hardening & Cross-Runtime Parity (`cloudflare-companion/src/worker.mjs`)
- **Strict CVSS v3.0 / v3.1 / v4.0 Parser Parity (`parseCvssEdge`):** Now enforces all 8 mandatory v3 base metrics and all 11 mandatory v4 base metrics (never defaulting missing fields), rejects duplicate/unknown metrics and malformed prefixes, matches exact v3.0 `roundup30` vs. v3.1 `roundup31` and environmental calculations, and normalizes v4.0 `U:` Title Case identically to `src/delta_t/cvss.py`.
- **Conservative Repository Telemetry (`inspectGithubRepoLight`):** Failed, 404, 403/rate-limited, timed-out, exception, or invalid-slug lookups now return `confidence: "low"` and zero CI/test/guardrail credit (fixing prior optimistic `has_ci: true, has_tests: true` fallback); truncated trees cap confidence at `"medium"`; static Edge MT awards at most `+1` (`MT:3`) only when both workflows and substantive test-named source files exist on an intact tree.
- **Strict Input Validation & Bounded JSON Streaming (`runEdgeAssessment`, `parseOptionalBool`, `readJsonObject`):** Rejects supplied-but-invalid `exposure`, `mission_tier`, `data`, and boolean strings with HTTP `400` instead of silently substituting defaults; streams JSON request bodies incrementally via `request.body.getReader()` and cancels immediately with HTTP `413` once cumulative bytes exceed `maxBytes` (even without `Content-Length`).
- **Expanded Parity & Edge Hardening Tests (`tests/test_py_js_parity.py`, `tests/test_v043_edge_hardening.py`):** `tests/test_py_js_parity.py` now runs **85 parity cases** (`50` golden + `7` v0.4.2 auto/deployer/coordinator positive cases + `28` negative CVSS/enum/fail-closed checks), complemented by `78` additional strict CVSS/telemetry/streaming tests in `tests/test_v043_edge_hardening.py`.

### Evidence Semantics, Benchmark Integrity & CI Lint
- **Operator-Asserted MT Evidence Provenance (`model.py`, `calculator.py`, `cli.py`, `schemas/carver-v-1.0.schema.json`, `worker.mjs`):** Added `evidence_provenance` (`"static_analysis"` vs. `"operator_asserted"`) inside `standalone_mitigation_tempo` and CLI text/Markdown rendering so higher `mt_evidence_level` tiers are unmistakably marked as operator-asserted rather than independently verified by `delta-t`.
- **Fail-Closed Benchmark Integrity (`benchmarks/run_temporal_split.py`, `empirical_tempo_study.py`, `tests/test_benchmarks_integrity.py`):** Emits `strictly_disjoint_cohort: null` with explicit reason when `corpora.json` is absent; fails `--reproduce` loudly when any loaded source file lacks a manifest SHA-256 entry or when any requested yearly NVD feed is missing (`years_requested` vs. `years_loaded` vs. `years_missing`).
- **CI `benchmarks/` Lint & Wiki Qualification (`.github/workflows/ci.yml`, `docs/wiki/04-*.md`):** Resolved all 5 `ruff` diagnostics in `benchmarks/`, expanded CI linting to `ruff check src tests scripts benchmarks`, and qualified `551` / `8,146` ledger stats in Wiki page `04` as current-snapshot threat-intel-assisted groupings.

---

## [0.4.2] - 2026-12-27

### Security Fixes (P0 — CI Gate Hardening)
- **Disabled Untrusted `.delta-t.toml` Auto-Loading (`src/delta_t/config.py`, `calculator.py`, `batch.py`, `cli.py`, `action.yml`):** `delta-t` no longer auto-discovers `.delta-t.toml` inside a scanned repository, preventing untrusted PR authors from overriding `tau_d_minutes`, `ssvc.role`, or `ssvc.exposure` to bypass `--fail-on` / `--fail-on-tempo` CI gates. Configuration is now loaded **only** when explicitly specified via `--config <path>` (or Action `config` input), and active overrides are displayed prominently as `config_applied` across text, JSON, Markdown, batch, HTML, and SARIF outputs.
- **Fixed CLI / Action Precedence Over `--config`:** Switched config-overridable parameters (`--ssvc-role`, `--safety-impact`, `--ssvc-exposure`, `--mission-impact`, `--tau-d-minutes`, `--mt-evidence-level`, `--mt-evidence-ref`, `--eta`) to `None` sentinels so explicit CLI, Python API, or GitHub Action flags (including `--ssvc-role coordinator`) always override values in `--config`.
- **Enforced `>= 1.0` Minute Floor on `tau_d_minutes` & `tau_d_ladder`:** Rejects sub-minute values (e.g. `0.01`) fail-closed with `ValueError` instead of rounding to `0.0`.
- **Removed Tracked Private Worker Name:** Removed the hardcoded private tail-consumer name from `tests/test_v033_honesty_and_invariants.py` (now asserts `tail_consumers` absence structurally) and updated `AGENTS.md` to require `-c wrangler.local.jsonc` for maintainer deploys.

### Schema & Deployer Reporting Fixes (P0 / P1)
- **Updated Published JSON Schema (`schemas/carver-v-1.0.schema.json`, `schema_version: "carver-v/1.1-draft"`):** Added mutually exclusive `oneOf` contracts for `role: "coordinator"` (`cisa_coordinator_2_0_3`) and `role: "deployer"` (`certcc_deployer_1_0_0` + `certcc_human_impact_1_0_0`), removed the stale `cisa_deployer_2_0_3` enum entry, added role-neutral `carver_v.ssvc_decision` (keeping `gov_cisa_ssvc_decision` strictly Coordinator-only / `null` on Deployer), and added real `Draft202012Validator` (`dev`-only `jsonschema`) enforcement in CI (`DELTA_T_REQUIRE_JSONSCHEMA=1`).
- **Role-Aware Deployer Reporting (`cli.py`, `batch.py`, `html_report.py`, `sarif.py`, `action.yml`):** Fixed Markdown, `BatchAssessment` (`ssvc_counts`, `urgent_count`, `noise_reduction_pct`), HTML batch KPIs/filters, and SARIF outputs to accurately render `CERT/CC Deployer` verbs (`IMMEDIATE` / `OUT-OF-CYCLE` / `SCHEDULED` / `DEFER`) without Coordinator mislabeling; exposed `ssvc-exposure`, `safety-impact`, `mission-impact`, `strict-ssvc`, `tau-d-minutes`, `mt-evidence-level`, `mt-evidence-ref`, `eta`, and `config` in `action.yml`.

### SSVC Input Semantics, MT Evidence Enforcement & Edge Parity
- **Added `--mission-impact` & `--strict-ssvc` + Per-Factor `input_provenance`:** Operators can now set Deployer `mission_impact` (`degraded|mef_support_crippled|mef_failure|mission_failure`) across CLI, `.delta-t.toml`, `action.yml`, and `deltat.dev`; explicit `--exposure` is no longer silently downgraded by CVSS `AV:L`/`AV:A`; EPSS-inferred exploitation is explicitly tagged `exploitation_source: "epss_inferred"` (never presented as confirmed exploitation); and `--strict-ssvc` rejects unverified Deployer safety/mission defaults.
- **Tightened `mt_evidence_level` Enforcement & Reconciled Vocabulary:** Standardized all docs (`SPEC.md`, `README.md`, `CHANGELOG.md`, `docs/wiki/*`, Edge UI) on the canonical code/schema vocabulary (`static`, `configured`, `tested`, `operational-measured`, `effectiveness-verified`) with a CI lock test; pure static inspection now caps at `static`, unreferenced timing overrides stay `configured` (`MT-TAU-D-OPERATOR-ESTIMATE`), and `effectiveness-verified` requires both explicit `eta` and non-empty `--mt-evidence-ref` / `mt_evidence_ref`.
- **Cloudflare Edge Parity & Website Honesty (`worker.mjs`, `ui/{home,ledger,triage,docs}.mjs`):** Fixed `mission_tier="auto"` criticality fallback and Deployer exposure parity, made `lookupHumanImpactEdge()` fail-closed (throwing on unknown composites instead of defaulting to `"low"`), expanded Python↔JS parity coverage (`50` golden cases + `7` additional auto/deployer/coordinator cases = `57` positive cases in `tests/test_py_js_parity.py`), and removed retired `61%`/`38.95%` KEV and unverified `68% (509/747)` chain figures from UI and wiki (locked by CI scan).

### Benchmark Methodology Hardening (`benchmarks/`)
- **Retrospective Time-Cohort & Empirical Study Hardening (`run_temporal_split.py`, `empirical_tempo_study.py`, `run_benchmark.py`, `tests/test_benchmarks_integrity.py`):** Reclassified current-NVD time-cohort evaluation honestly (`192,879` CVEs / `475` strictly post-publication KEVs after excluding `168` pre/same-day KEVs and `410` post-snapshot CVEs), added right-censoring-free `30d`/`90d`/`180d` horizons, stripped embedded CVSS `/E:*` exploit-maturity metrics during structural ablation (`12,470` stripped), switched to exact permutation-invariant tie-aware expected PR-AUC & top-k recall, added full production batch-ranking comparison and calibration-set overlap/disjoint metrics (`84` overlapping CVEs), removed KEV-CWE fallback from strict disclosure-time `empirical_tempo_study.py`, and recorded SHA-256 hashes across `corpus_manifest.json` (`v2`).

---

## [0.4.1] - 2026-12-26

### Documentation & Web UI Polish
- **Cloudflare Companion UI (`deltat.dev`):** Replaced the uncontextualized `62,359/s` microbenchmark stat tile in `cloudflare-companion/src/ui/ledger.mjs` with the verified `0 crashes · 451,790 full-census runs (2017–2026)` figure; updated `cloudflare-companion/src/ui/home.mjs` to replace stale `[Δt_p10 .. Δt_p90]` and `"14-day breach risk"` copy with `tempo_band`, `mt_evidence_level`, `36 + 72` CERT/CC SSVC parity, and modeled 14-day exploitation-activity exposure wording.
- **Comprehensive Wiki Sync (`docs/wiki/`):** Fixed `02-Math-and-CARVER-V-Engine.md` (`T_A = (A + V + Rz)/3`, `tempo_band` `±25%/40%/60%` formula, honest EPSS population-prior terminology, 5-tier `mt_evidence_level`, `.delta-t.toml`, modular `src/delta_t/code_inspector/`, and both vendored 36-row Coordinator + 72-row CERT/CC Deployer SSVC trees), refreshed `Home.md` TOC/diagram, and added all `v0.3.4`/`v0.4.0` flags (`--ssvc-role`, `--safety-impact`, `--ssvc-exposure`, `--tau-d-minutes`, `--mt-evidence-level`, `--config`, `--vex-out`, `--html-out`) to `05-CLI-Env-and-Rule-Index.md`.
- **README & Contributor Docs:** Updated `README.md` Mode 2 summary to highlight both authentic vendored SSVC trees (`coordinator` + `deployer`) and updated `AGENTS.md` to reflect the 7-job CI matrix (including `ruff` + `coverage >= 80%`).

---

## [0.4.0] - 2026-12-26

### Breaking Changes (Pre-Beta — End of `0.3.x` Compatibility Aliases)
- **Removed Deprecated `0.3.x` Statistical & EPSS JSON Aliases:** Removed `delta_t_p10_minutes`, `delta_t_p90_minutes`, `delta_t_ci_human`, `p_breach_14d_unmitigated`, `p_breach_pre_guardrail`, `p_breach_14d_guarded`, and `relative_14d_risk_reduction` from Python outputs, `schemas/carver-v-1.0.schema.json`, and Cloudflare Edge API responses. Use the canonical honest fields introduced in `v0.3.3`: `tempo_band_min_minutes`, `tempo_band_max_minutes`, `tempo_band_human`, `p_exploitation_activity_14d_unmitigated`, `p_exploitation_activity_pre_guardrail`, `p_exploitation_activity_14d_guarded`, and `modeled_14d_exposure_reduction`.
- **Removed Deprecated `--ssvc-role deployer-legacy`:** Removed the custom 36-row `deployer-legacy` escape hatch and `CISA_SSVC_DEPLOYER_*` tables from Python, `scripts/sync_engine_data.py`, `cloudflare-companion/src/engine_data.mjs`, `worker.mjs`, and `triage.mjs`. Only the two authentic, vendored CERT/CC SSVC trees (`coordinator` 36-row and `deployer` 72-row + 16-row Human Impact) remain.

### Added
- **Empirical Tempo Feasibility Study (`benchmarks/empirical_tempo_study.py` & `benchmarks/README.md §6`):** Analyzed `1,867` NVD+KEV CVEs (`960` modern `>= 2022-01-01`). Demonstrated that `26.67%` are zero-day/pre-NVD (`lag <= 0d`), median NVD→KEV lag is `7.0d` (`IQR 0–69d`), and disclosure-time `τ_A` vs. KEV lag shows weak Spearman correlation (`r_s = -0.209`, `-0.019` on `lag > 0d`) — confirming NVD+KEV timestamps cannot empirically fit attacker stopwatches, justifying keeping `τ_A` ordinal while shifting empirical measurement onto org-owned defender latency (`τ_D`).
- **5-Tier Mitigation Tempo Evidence Hierarchy (`mt_evidence_level`):** Every assessment now reports `static` → `configured` → `tested` → `operational-measured` → `effectiveness-verified` inside `standalone_mitigation_tempo.evidence_level` (making explicit that static repo inspection never proves production containment). *(Documentation wording reconciled to match the code/schema enum in `v0.4.2`.)*
- **Org-Specific Defender Tempo Calibration (`src/delta_t/config.py`, `.delta-t.toml`, `--tau-d-minutes`, `--mt-evidence-level`, `--config`):** Zero-dependency `.delta-t.toml` loader (`tomllib` on Python 3.11+, bounded stdlib subset parser on 3.10, symlink-safe with 64 KiB cap) supporting `[tempo]` (`tau_d_minutes`, `tau_d_ladder`, `mt_evidence_level`, `eta`) and `[ssvc]` defaults across `assess`, `batch`, and `action.yml`.
- **Adversarial `code_inspector` Decoy-Repo Corpus (`tests/test_inspector_adversarial.py`):** 10 realistic decoy repositories (empty tests, pass/docstring stubs, lint-only CI, commented-out WAF, irrelevant WAF for memory-safety, unrelated feature flags, dead-branch guardrails, cookbook/sample repos, symlink escapes, benign crown-jewel stems) plus `.delta-t.toml` & Python 3.10 fallback TOML parser tests.
- **Outbound Network Egress & Privacy Matrix (`SECURITY.md`):** Explicitly documents every destination, HTTP method, transmitted payload field, and guaranteed non-transmitted data across `--offline`, default online lookups, `--intel-mirror`, `--telemetry`, `delta-t fuse`, and `--webhook`.

### Refactored
- **Modularized Monolithic Core Modules (Zero Public-API Breaks):**
  - Split `src/delta_t/fusion.py` (3,053 lines) into `src/delta_t/fusion/{__init__,http_security,chains,dotenv,llm,store}.py`.
  - Split `src/delta_t/code_inspector.py` (2,277 lines) into `src/delta_t/code_inspector/{__init__,constants,workflows,ast_analyzers,manifests,scanner}.py`.
  - Locked all public exports and mock seams with `tests/test_modular_seams.py`.

---

## [0.3.5] - 2026-12-26

### Added
- **External-Oracle Conformance Suite (`tests/test_external_oracles.py`):** Independently validated FIRST.org CVSS v3.0 (including v3.0-vs-v3.1 `ModifiedImpact` divergences), CVSS v3.1 (Base + Temporal + Environmental), CVSS v4.0 (Base + Threat + Environmental + Safety `MSI:S`/`MSA:S` + Supplemental), Bugcrowd VRT priority oracle across all 27 classes + 5 tiers, and structural conformance checks against vendored subsets of OASIS SARIF v2.1.0 & OpenVEX v0.2.0 (`tests/fixtures/schemas/`).
- **50-Case Python ↔ Cloudflare Edge Parity Suite (`tests/test_py_js_parity.py`):** Verifies exact CVSS, CARVER-V 6-axis, SSVC (Coordinator v2.0.3, Deployer v1.0.0, Human Impact v1.0.0, `deployer-legacy`), and OODA/EPSS parity between `src/delta_t/` and `cloudflare-companion/src/worker.mjs`. Fixed 4 edge parity gaps uncovered by the suite (`epss=0/1` honest field names, CVSS v4.0 safety `C=5`/`E=5` override, `E-SUB-LOW` scope adjustment, numeric CBS internet `A=5` floor).
- **CI Quality Gates (`.github/workflows/ci.yml`):** Enforced `DELTA_T_REQUIRE_NODE=1` across all Node parity/edge tests (zero silent skips in CI), added `scripts/sync_engine_data.py --check` drift gate, and added a dev-only `lint-and-coverage` job (`ruff check src tests scripts` + `coverage report --fail-under=80`, keeping runtime `dependencies = []`).

### Fixed
- **Fusion Center HTTP Transport Dependency Injection (`src/delta_t/fusion.py`):** Replaced the fragile `getattr(urllib.request.urlopen, "__module__", "")` test-detection branch with explicit `opener=` / `http_opener=` dependency injection and `_build_fusion_opener()`. Added a real loopback HTTP 301/302/307/308 redirect-blocking test confirming `_NoRedirectHandler` prevents cross-host credential forwarding.
- **SARIF v2.1.0 Deployer Level Mapping (`src/delta_t/sarif.py`):** Mapped authentic Deployer outcomes `IMMEDIATE` / `OUT-OF-CYCLE` → `error`, `SCHEDULED` → `warning`, `DEFER` → `note`.
- **Latent Typing & Lint Fixes:** Fixed missing `Set` import in `src/delta_t/calculator.py` and resolved all `ruff` `E4/E7/E9/F/B` diagnostics across `src/`, `tests/`, and `scripts/`.

---

## [0.3.4] - 2026-12-26

### Breaking Changes (Pre-Beta)
- **`--ssvc-role deployer` now evaluates the authentic 72-row CERT/CC Deployer Patch Application Priority tree (`certcc_deployer_1_0_0`)** paired with the official 16-row **CERT/CC Human Impact** composite (`certcc_human_impact_1_0_0`), emitting native Deployer decisions (`IMMEDIATE`, `OUT-OF-CYCLE`, `SCHEDULED`, `DEFER`) instead of the custom 36-row stricter Coordinator variant previously mislabeled `cisa_deployer_2_0_3`.
  - **Migration / Compatibility:** `--fail-on` accepts both Coordinator (`ACT|ATTEND|TRACK*|TRACK`) and Deployer (`IMMEDIATE|OUT-OF-CYCLE|SCHEDULED|DEFER`) verbs via the published 4-rank mapping table in `SPEC.md §6.3`, and JSON payloads include `coordinator_equivalent` inside `carver_v.ssvc_decision_tree`.
  - **Deprecated `0.3.x` Escape Hatch:** Pipelines requiring the exact previous 36-row behavior during `0.3.x` migration may temporarily pass `--ssvc-role deployer-legacy` (emits a deprecation warning on `stderr`; scheduled for removal in `0.4.0`).

### Added
- **MIT-Licensed CERT/CC SSVC Fixtures:** Vendored official JSON decision tables (`cisa_coordinator_2_0_3.json`, `deployer_patch_application_priority_1_0_0.json`, `human_impact_1_0_0.json`) from `CERTCC/SSVC/data/json/decision_tables/` at pinned commit `d65fa668eb51c63a090b2b2c4dfa975338b2475a` (with CMU/SEI license attribution in `NOTICE`).
- **New Deployer CLI / Action / API Inputs:** `--safety-impact` (`auto|none|negligible|minor|marginal|major|critical|catastrophic`) and `--ssvc-exposure` (`auto|small|controlled|open`) with conservative default mapping (`auth-internet` defaults to `open` unless explicitly overridden to `controlled`; CVSS v4.0 safety maps to `critical`, never `catastrophic`).
- **Deterministic Edge Data Generator (`scripts/sync_engine_data.py`):** Generates `cloudflare-companion/src/engine_data.mjs` directly from Python core tables (`cvss4_tables`, `cwe`, `vrt`, `model`) with `--check` CI drift verification. Removed duplicated hardcoded SSVC tables from `cloudflare-companion/src/worker.mjs` and exposed all 32 VRT presets (`P1`–`P5` + 27 classes) on the Edge companion.
- **Standards Conformance Tests (`tests/test_v034_ssvc_and_sync.py`):** Cell-for-cell diff verification of all 36 Coordinator rows, 72 Deployer rows, and 16 Human Impact rows against vendored CERT/CC JSONs, plus 24+ worked-example golden-input fixtures and generator drift tests.

---

## [0.3.3] - 2026-12-26

### Scientific Honesty & Benchmark Integrity
- **Non-Circular Ablated & Temporal-Split Benchmarks:** Added `--ablate-intel` and `--reproduce` (`benchmarks/results/corpus_manifest.json`) to `benchmarks/run_benchmark.py` and introduced `benchmarks/run_temporal_split.py` (`2024-01-01` cutoff across 193,457 CVEs / 643 subsequent KEVs with zero threat intel). Replaced circular headline claims in `README.md`, `benchmarks/README.md`, `docs/wiki/`, and `deltat.dev`.
- **Honest Statistical & Semantic Labels:**
  - Renamed telemetry-completeness spreads to `tempo_band_min_minutes`, `tempo_band_max_minutes`, `tempo_band_human` (keeping `delta_t_p10_minutes` / `delta_t_p90_minutes` / `delta_t_ci_human` as deprecated `0.3.x` aliases).
  - Renamed constant-hazard FIRST EPSS outputs to `p_exploitation_activity_14d_unmitigated`, `p_exploitation_activity_pre_guardrail`, `p_exploitation_activity_14d_guarded`, `modeled_14d_exposure_reduction` (keeping `p_breach_*` / `relative_14d_risk_reduction` as deprecated `0.3.x` aliases) with explicit population-prior caveat.
  - Added `adversary_tempo_index` (`T_A`) and separate secondary `readiness_advisory` so SSVC stays the single primary action.
- **Documentation & Hygiene:** Reconciled corpus counts (`339,423` unique NVD CVEs / `428,094` web ledger entries / `451,790` full-census assessments / `856,188` dual-posture web evaluations), fixed 32 VRT presets vs. 254 ledger leaves, pinned CWE/ladder snapshots in `tests/test_v033_honesty_and_invariants.py`, and removed private tail consumer metadata from tracked `cloudflare-companion/wrangler.jsonc`.

---

## [0.3.2] - 2026-12-26
- **Prompt Injection & SQL Injection Hardening (`tests/test_security_injection_v032.py`):** Patched `PI-01`–`PI-05` in Fusion Center LLM prompting/validation and verified parameterized SQLite + Cloudflare D1 queries. Added Homebrew install guidance on `deltat.dev`.

---

## [0.3.1] - 2026-12-26
- **End-to-End Security Audit Remediation (`tests/test_security_e2e_v031.py`):** Hardened HTTP SSRF/redirect stripping, filesystem symlink confinement, terminal ANSI sanitization, and GitHub Action `$RUNNER_TEMP` confinement. Automated `dev` → `main` release pipeline and Homebrew tap sync.

---

## [0.3.0] - 2026-12-25
- Initial pre-beta public release with `CARVER-V/MT`, CVSS v3.0/v3.1/v4.0 exact scoring, 207-CWE catalog, Bugcrowd VRT presets, multi-scanner & SBOM batch ingestion, SARIF v2.1.0 & OpenVEX v0.2.0 export, local SQLite Fusion Center, GitHub Action, and Cloudflare Edge Companion (`deltat.dev`).
