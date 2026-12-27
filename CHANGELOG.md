# Changelog

All notable changes to `delta-t` are documented in this file.
The project is currently pre-beta (`0.x.y`). Breaking changes within pre-1.0 releases are explicitly called out below.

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
