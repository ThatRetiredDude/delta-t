# `Δt` (`delta-t`) Benchmark Suite, Ablation Results, Temporal Split & Corpus Reconciliation

Transparent, reproducible evaluation of `Δt` (`delta-t`) across three distinct evaluation regimes — explicitly separating **with-threat-intel triage propagation**, **zero-intel structural ablation**, and **cutoff-strict prospective temporal ranking** (100% Python stdlib).

---

## 1. Inputs, Leakage Disclosure & Scientific Interpretation

> **Read this first — why earlier single-number summaries were retired in `v0.3.3`:**
> When `in_kev` and `epss` are supplied to `delta-t`, CISA SSVC maps `in_kev=True` directly to `Exploitation=active` (`ACT`/`ATTEND`) and dampens non-KEV `EPSS < 1%` items toward `TRACK`. Comparing a KEV-fed `delta-t` run against raw `CVSS >= 9.0` (which was *not* given KEV) measures **faithful threat-intel propagation and noise suppression**, NOT prospective prediction of future exploitation. Below we report **all three modes side-by-side** without hiding the structural-only ablation or prospective temporal results.

| Mode | Threat Intel Supplied to Scorer | What It Actually Measures | Ground-Truth Leakage? |
| :--- | :--- | :--- | :--- |
| **A. With Live Threat Intel** (`run_benchmark.py`, `run_full_census.py`) | `in_kev`, `has_poc`, `epss` (current snapshot) | Parser reliability, CWE/VRT coverage, SSVC propagation fidelity, cross-version `v3.1↔v4.0` parity, and posture context overrides | **Yes for KEV recall / noise compression** (`in_kev` & `epss` are inputs); **No** for parser crashes or `v3.1↔v4.0` parity |
| **B. Structural-Only Ablation** (`run_benchmark.py --ablate-intel`) | **None** (`in_kev=False`, `has_poc=False`, `epss=None`) | Pure CVSS + CWE + repo-posture scoring behavior without threat intelligence | **None** for KEV/EPSS; hand-authored CWE priors + 280-case `0.3.0` zero/low-CIA clamps disclosed below |
| **C. Prospective Temporal Split (`>= 2024-01-01`)** (`run_temporal_split.py`) | **None** (disclosure-time CVSS + CWE only) | Whether structural `CARVER-V` / `Δt` outranks raw `CVSS` at **identical alert volumes** for predicting post-cutoff KEV additions | **Zero post-disclosure intel leakage**; hand-authored 207-CWE domain priors (not statistically fitted to NVD/KEV) + 280-case `seed=20261225` zero/low-CIA clamps disclosed |

---

## 2. Corpus Reconciliation (Why Different Counts Appear Across Reports)

Earlier documentation cited `339,423`, `428,094`, `451,790`, and `856,188` without reconciling them. They are two distinct scripts measuring different time spans and units:

| Script / Artifact | Time Span | Exact Composition | Total Evaluations |
| :--- | :---: | :--- | :---: |
| **`benchmarks/run_full_census.py`** (`census_2017_2026_summary.json`) | `2017–2026` + pre-2017 KEVs | `339,423` unique CVEs → `400,490` CVSS vectors (`294,845` v3.1 + `61,143` v4.0 + `44,502` v3.0) + `48,252` dual `v3.1↔v4.0` pair checks + `3,048` Bugcrowd VRT runs (`254` official leaves × `12` postures) | **`451,790`** assessments (`0` crashes / `0` parse errors) |
| **`benchmarks/build_historical_ledger.py`** (`all_time_1999_2026_ledger_summary.json`, powering `deltat.dev/ledger`) | `1999–2026` (all-time) | `61,228` CVSS v4.0 + `251,550` CVSS v3.1 + `43,084` CVSS v3.0 + `71,978` pre-2016 CVSS v2.0 `CBS` + `254` Bugcrowd VRT leaves = **`428,094` entries**, each scored across **2 postures** (`Prod MT:4` & `HVA MT:2`) | **`856,188`** dual-posture assessments |
| **`benchmarks/run_temporal_split.py`** (`temporal_split_2024.json`) | `2024-01-01` – `2026-12-25` | All non-rejected NVD CVEs published `>= 2024-01-01` with explicit CVSS v3.0/v3.1/v4.0 vectors (`643` subsequently added to CISA KEV) | **`193,457`** single-pass structural assessments |
| **`benchmarks/run_benchmark.py`** (`corpora.json`, `seed=20261225`) | Stratified disjoint splits | `280` Calibration + `120` Blind Holdout + `4,000` Disjoint Bulk Replay | **`4,400`** stratified cases |

*(Note on Bugcrowd VRT counts: the benchmark corpus and `deltat.dev` historical ledger index **`254` official Bugcrowd VRT taxonomy leaves**, whereas the `delta-t` CLI `--vrt` flag ships **`32` built-in presets** — `27` specific classes + `5` priority tiers `P1–P5`.)*

---

## 3. Cutoff-Strict Prospective Temporal Split (`>= 2024-01-01`, Zero Threat Intel)

Evaluated across **`193,457`** NVD CVEs published on or after `2024-01-01` (`643` subsequently added to CISA KEV; base rate `0.3324%`) on a standardized `MT4_CI_SERVICE` (`internet` / `prod`) posture with **`in_kev=False`, `has_poc=False`, `epss=None`**. No Brier score is reported because neither `CARVER-V` nor `CVSS` emits a calibrated probability.

| Metric / Alert Budget | `Δt` Structural `CARVER-V` | `Δt` Structural Tempo (`-Δt`) | Baseline: Raw `CVSS` Base |
| :--- | :---: | :---: | :---: |
| **Ranking PR-AUC** (higher is better) | `0.00964` | `0.00560` | **`0.01582`** |
| **Top-5% Alert Volume** (`k = 9,673`) — Recall / Precision / F1 | `18.66%` (`120/643`) · `1.241%` · `2.326%` | `6.53%` (`42/643`) · `0.434%` · `0.814%` | **`25.97%`** (`167/643`) · `1.726%` · `3.238%` |
| **Matched `CVSS >= 9.0` Volume** (`k = 20,201`, `10.44%`) — Recall / Precision / F1 | `36.24%` (`233/643`) · `1.153%` · `2.236%` | `13.53%` (`87/643`) · `0.431%` · `0.835%` | **`46.03%`** (`296/643`) · `1.465%` · `2.840%` |
| **Structural SSVC `ACT`/`ATTEND` without threat intel** | `181` CVEs *(CVSS v4.0 `S:P` safety elevation only)* | — | — |

**Honest conclusion:** When stripped of threat intelligence (`KEV`, `EPSS`, `PoC`) and target-specific repository/mission differences, `delta-t`'s structural score does **not** beat raw CVSS at prospectively forecasting which newly disclosed CVEs will later enter CISA KEV. `delta-t` is an **operational decision-support layer** designed to fuse live threat intelligence (`KEV`/`EPSS`/`PoC`) + verified repository guardrails (`MT`, dependency reachability, HVA context) + standards-based SSVC — not a zero-intel KEV forecaster.

---

## 4. Stratified Splits: With Live Threat Intel vs. Structural-Only Ablation (`n = 4,400`)

| Metric | Holdout (`n=120`) **With Intel** | Holdout (`n=120`) **Ablated (No Intel)** | Bulk Replay (`n=4,000`) **With Intel** | Bulk Replay (`n=4,000`) **Ablated (No Intel)** |
| :--- | :---: | :---: | :---: | :---: |
| **CISA KEV → `ACT`/`ATTEND`** *(propagation vs structural)* | `100.00%` (`15/15`)* | **`0.00%`** (`0/15`)† | `98.01%` (`296/302`)* | **`0.00%`** (`0/302`)† |
| *Reference: Raw `CVSS >= 9.0` KEV share* | `33.33%` (`5/15`) | `33.33%` (`5/15`) | `37.09%` (`112/302`) | `37.09%` (`112/302`) |
| **Low-EPSS Non-KEV High-CVSS → `TRACK`/`TRACK*`** | `100.00%` (`26/26`)* | `100.00%` (`26/26`) | `100.00%` (`786/786`)* | `100.00%` (`786/786`) |
| **Cross-Version `v3.1 ↔ v4.0` Exact SSVC Parity** | `100.00%` (`5/5`) | `100.00%` (`5/5`) | `100.00%` (`263/263`) | `100.00%` (`263/263`) |
| **Bugcrowd VRT `P1→P5` Spearman `r_s` (`CARVER-V`)** | `0.8483` | **`0.7765`** | `0.8558` | **`0.7992`** |
| **Context Override (`HVA MT:2 P2` > `Sandbox MT:5 P1`)** | `PASS` | `PASS` | `PASS` | `PASS` |

*\*With-intel columns reflect faithful propagation of supplied `in_kev` and `epss` labels through CISA SSVC v2.0.3 — not independent prediction.*
*†Under official CISA Coordinator v2.0.3 (`cisa_coordinator_2_0_3`), `Exploitation=none` on `Mission=medium` (`prod`) deterministically maps to `TRACK` (never `ACT`/`ATTEND`), confirming zero leakage in the ablated run.*

---

## 5. Parser Resilience & Reproducible Throughput Microbenchmark

- **Parser coverage across `451,790` 2017–2026 census evaluations:** `0` crashes, `0` parser errors across `294,845` CVSS v3.1, `61,143` CVSS v4.0, and `44,502` CVSS v3.0 vectors; `96.78%` hit rate against the 207 explicit leaf CWE catalog; `99.28%` exact SSVC parity on `31,167` metric-aligned dual `v3.1 ↔ v4.0` pairs.
- **Documented throughput microbenchmark (`temporal_split_2024.json`):** **`11,576.5 assessments/sec`** on a single core (`193,457` offline `assess_vulnerability()` calls in `16.71s`, precollected `RepoTelemetry`, zero network I/O, Python 3.15 on macOS arm64). Multi-core census throughput (`~62k/sec` on 8 cores) measures the same offline precollected-telemetry scoring kernel — not live GitHub API or AST repo scanning latency.

---

## 6. Empirical Tempo Calibration Feasibility Study (`benchmarks/empirical_tempo_study.py`)

Before expanding `tau_A` calibration claims in `v0.4.0`, we ran an empirical feasibility spike (`benchmarks/results/empirical_tempo_study.json`) across all **`1,867`** matched CISA KEV + NVD 2.0 vulnerabilities — focusing on the **`960`** modern post-KEV-launch CVEs (`nvd_published >= 2022-01-01`) to eliminate pre-2021 backfill bias.

> **Key Caveat:** CISA KEV `dateAdded` is a *delayed public cataloging date*, NOT the timestamp of first observed wild exploitation or PoC release.

| Modern Cohort (`nvd_published >= 2022-01-01`) | `n` | Zero-Day / Pre-NVD (`lag <= 0d`) | `<= 7d` | `<= 30d` | Median Lag | IQR (`p25–p75`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **All Modern KEVs** | `960` | `26.67%` | `50.94%` | `65.73%` | **`7.0d`** | `0.0d – 69.0d` |
| **Ransomware = Known** vs. **Unknown** | `161` / `799` | `24.84%` / `27.03%` | `50.31%` / `51.06%` | `69.57%` / `64.96%` | `7.0d` / `7.0d` | `1–44d` / `0–72.5d` |
| **CVSS `AV:N` (Network)** | `752` | `22.21%` | `48.14%` | `64.89%` | `8.0d` | `1.0d – 69.5d` |
| **CVSS `AV:L` (Local — OS/Browser 0-days)** | `188` | **`45.74%`** | `63.83%` | `71.81%` | **`1.0d`** | `0.0d – 50.25d` |
| **CWE Family: `memory-safety`** | `205` | **`45.37%`** | `66.83%` | `77.07%` | **`1.0d`** | `0.0d – 21.0d` |
| **CWE Family: `injection-rce`** | `210` | `13.81%` | `42.38%` | `59.52%` | `11.5d` | `2.0d – 91.0d` |
| **CWE Family: `client-web`** | `38` | `10.53%` | `26.32%` | `34.21%` | `155.0d` | `6.5d – 337.25d` |

- **Disclosure-time `tau_a_minutes` vs. NVD→KEV Lag Spearman Rank Correlation:** **`r_s = -0.209`** across all `960` modern KEVs (**`r_s = -0.019`** on strictly post-disclosure `lag > 0d` KEVs). The negative overall correlation is driven by `AV:L` / `memory-safety` browser and OS vulnerabilities that score slower `tau_a` structurally at disclosure yet enter NVD disproportionately as already-exploited 0-days (`45%+` at `lag <= 0d`).
- **Feasibility Verdict:** Public NVD + CISA KEV timestamps **cannot** empirically fit minute- or hour-scale attacker clocks (`tau_A`). Fitting true attacker timelines requires commercial first-observed-exploitation sensor feeds (GreyNoise/Shadowserver/VulnCheck), PoC commit timestamps, and survival-censored non-KEV observations. Accordingly, `v0.4.0` preserves honest ordinal framing for `tau_A` and focuses operational measurement on the **defender side**, where organizations *can* measure real deployment and containment latency (`--tau-d-minutes`, `.delta-t.toml`, and 5-tier `mt_evidence_level`).

---

## 7. Reproducing & Manifest Verification

Snapshot hashes for the cached local corpora are pinned in [`benchmarks/results/corpus_manifest.json`](results/corpus_manifest.json). Pass `--reproduce` to fail loudly if local cached data has drifted from the manifest:

```bash
# 1. Stratified splits (with live intel vs structural-only ablation)
PYTHONPATH=src python3 benchmarks/run_benchmark.py --split holdout --reproduce --out benchmarks/results/holdout_final.json
PYTHONPATH=src python3 benchmarks/run_benchmark.py --split holdout --ablate-intel --reproduce --out benchmarks/results/holdout_ablated.json
PYTHONPATH=src python3 benchmarks/run_benchmark.py --split bulk_replay --ablate-intel --reproduce --out benchmarks/results/bulk_replay_4000_ablated.json

# 2. Cutoff-strict 2024-01-01 prospective temporal split (zero threat intel)
PYTHONPATH=src python3 benchmarks/run_temporal_split.py --cutoff 2024-01-01 --out benchmarks/results/temporal_split_2024.json

# 3. Empirical tempo calibration feasibility study (NVD + CISA KEV)
PYTHONPATH=src python3 benchmarks/empirical_tempo_study.py
```
