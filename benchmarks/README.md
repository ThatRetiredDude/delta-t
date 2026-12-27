# `Δt` (`delta-t`) Benchmark Suite, Ablation Results, Retrospective Time-Cohort Evaluation & Corpus Reconciliation

Transparent, reproducible evaluation of `Δt` (`delta-t`) across three distinct evaluation regimes — explicitly separating **with-threat-intel triage propagation**, **zero-intel structural ablation**, and **retrospective time-cohort structural ranking** (100% Python stdlib).

---

## 1. Inputs, Leakage Disclosure & Scientific Interpretation

> **Read this first — why earlier single-number summaries were retired in `v0.3.3` and further hardened in `v0.4.1`:**
> When `in_kev` and `epss` are supplied to `delta-t`, CISA SSVC maps `in_kev=True` directly to `Exploitation=active` (`ACT`/`ATTEND`) and dampens non-KEV `EPSS < 1%` items toward `TRACK`. Comparing a KEV-fed `delta-t` run against raw `CVSS >= 9.0` (which was *not* given KEV) measures **faithful threat-intel propagation and noise suppression**, NOT prospective prediction of future exploitation.
>
> **Retrospective Current-NVD Disclosure:** All NVD-based studies below use point-in-time NVD 2.0 feeds (not immutable day-0 publication snapshots); CVSS vectors and CWE assignments may reflect post-disclosure analyst revisions. In every structural-only track, embedded CVSS temporal / exploit-maturity tokens (`/E:*`, `/RL:*`, `/RC:*`) are stripped prior to scoring so threat intelligence cannot leak through CVSS vectors.

| Mode | Threat Intel Supplied to Scorer | What It Actually Measures | Ground-Truth / Metadata Leakage Disclosure |
| :--- | :--- | :--- | :--- |
| **A. With Live Threat Intel** (`run_benchmark.py`, `run_full_census.py`) | `in_kev`, `has_poc`, `epss` (current snapshot) | Parser reliability, CWE/VRT coverage, SSVC propagation fidelity, cross-version `v3.1↔v4.0` parity, and posture context overrides | **Yes for KEV recall / noise compression** (`in_kev` & `epss` are inputs); **No** for parser crashes or `v3.1↔v4.0` parity |
| **B. Structural-Only Ablation** (`run_benchmark.py --ablate-intel`) | **None** (`in_kev=False`, `has_poc=False`, `epss=None`, CVSS `/E:*` stripped) | Pure CVSS base/env + CWE + repo-posture scoring behavior without threat intelligence | **None** for KEV/EPSS/PoC/`/E:*`; hand-authored CWE priors + 280-case `0.3.0` zero/low-CIA clamps disclosed below |
| **C. Retrospective Time-Cohort Evaluation (`>= 2024-01-01`)** (`run_temporal_split.py`) | **None** (current NVD CVSS with `/E:*` stripped + NVD CWE only) | Whether structural `delta-t` (full production `batch.py` rank, raw `CARVER-V`, `-Δt`) outranks raw `CVSS` at **identical alert volumes** on strictly post-publication KEV additions (`dateAdded > published`) and fixed right-censoring-free horizons (`30d`, `90d`, `180d`) | **Retrospective current-NVD metadata** (not a day-0 NVD snapshot); zero KEV/EPSS/PoC/`/E:*` intel supplied; pre/same-day KEVs excluded; strictly disjoint metrics excluding overlapping 280-case calibration CVEs reported alongside full cohort |

---

## 2. Corpus Reconciliation (Why Different Counts Appear Across Reports)

Earlier documentation cited `339,423`, `428,094`, `451,790`, and `856,188` without reconciling them. They are distinct scripts measuring different time spans and units:

| Script / Artifact | Time Span | Exact Composition | Total Evaluations |
| :--- | :---: | :--- | :---: |
| **`benchmarks/run_full_census.py`** (`census_2017_2026_summary.json`) | `2017–2026` + pre-2017 KEVs | `339,423` unique CVEs → `400,490` CVSS vectors (`294,845` v3.1 + `61,143` v4.0 + `44,502` v3.0) + `48,252` dual `v3.1↔v4.0` pair checks + `3,048` Bugcrowd VRT runs (`254` official leaves × `12` postures) | **`451,790`** assessments (`0` crashes / `0` parse errors) |
| **`benchmarks/build_historical_ledger.py`** (`all_time_1999_2026_ledger_summary.json`, powering `deltat.dev/ledger`) | `1999–2026` (all-time) | `61,228` CVSS v4.0 + `251,550` CVSS v3.1 + `43,084` CVSS v3.0 + `71,978` pre-2016 CVSS v2.0 `CBS` + `254` Bugcrowd VRT leaves = **`428,094` entries**, each scored across **2 postures** (`Prod MT:4` & `HVA MT:2`) | **`856,188`** dual-posture assessments |
| **`benchmarks/run_temporal_split.py`** (`temporal_split_2024.json`) | `2024-01-01` – `2026-12-23` (snapshot) | `193,457` non-rejected CVEs in 2024–2026 NVD feeds with CVSS v3.0/v3.1/v4.0 → minus `410` published after KEV snapshot (`2026-12-23`) and `168` pre-NVD/same-day KEVs (`dateAdded <= published`) → **`192,879`** evaluated CVEs (`475` strictly post-publication KEVs) | **`192,879`** single-pass structural assessments (`12,470` `/E:*` vectors stripped) |
| **`benchmarks/run_benchmark.py`** (`corpora.json`, `seed=20261225`) | Stratified disjoint splits | `280` Calibration (`195` unique CVEs + `70` VRT) + `120` Blind Holdout + `4,000` Disjoint Bulk Replay | **`4,400`** stratified cases |

*(Note on Bugcrowd VRT counts: the benchmark corpus and `deltat.dev` historical ledger index **`254` official Bugcrowd VRT taxonomy leaves**, whereas the `delta-t` CLI `--vrt` flag ships **`32` built-in presets** — `27` specific classes + `5` priority tiers `P1–P5`. Note on NVD yearly feeds: `nvdcve-2.0-YYYY.json.gz` files are partitioned by CVE-ID year, so the dynamically derived `2024–2026` range covers CVE-2024 through CVE-2026 entries published in `[2024-01-01, 2026-12-23]`.)*

---

## 3. Retrospective Time-Cohort Structural-Only Evaluation (`2024-01-01` – `2026-12-23`, Zero Threat Intel)

**Honest classification (`delta_t_retrospective_time_cohort_structural_only`):** Retrospective time-cohort evaluation using current point-in-time NVD 2.0 metadata (NOT an immutable day-0 NVD snapshot; vectors and CWEs may reflect post-disclosure revisions).

**Hardened methodological controls:**
- **Strict post-publication KEV labels (`dateAdded > published`):** Out of `193,457` CVEs published `>= 2024-01-01` with CVSS, `410` published after KEV `dateReleased` (`2026-12-23`) and **`168` pre-NVD/same-day KEVs** (`20` pre-NVD + `148` same-day, `dateAdded <= published`) are excluded from future positive labels, leaving **`192,879`** evaluated CVEs with **`475`** strictly post-publication KEVs (`0.2463%` base rate).
- **CVSS exploit-maturity stripping:** **`12,470`** vectors carrying embedded `/E:*` (and `/RL:*`/`/RC:*`) metrics had temporal tokens stripped prior to scoring, eliminating `69` leaked SSVC elevations (`structural_ssvc_act_or_attend_without_intel` drops from `181` to **`112`**, solely CVSS v4.0 `S:P` safety elevations).
- **Tie-aware expected metrics:** Both Top-`k` and PR-AUC (Average Precision) use exact analytical expectations over uniform random tie-breaking within score tie groups (100% permutation-invariant). Raw integer `CARVER-V` is evaluated cleanly without hidden `+ 1/tau_a` tie-breaking.
- **Full production ranking column:** Evaluates the exact `delta_t.batch` production sort key `(SSVC_RANK DESC, pre_exploit_tempo_deficit DESC, OODA_RANK DESC, delta_t_minutes ASC, carver_raw DESC, cvss_base DESC)` alongside component scores.
- **Strict missing-corpus & missing-feed guards:** If `corpora.json` is not loaded (`corpora_loaded: false`), `strictly_disjoint_cohort` is emitted as `null` with an explicit `strictly_disjoint_omitted_reason` rather than fabricating a copy of the full cohort. `run_temporal_split.py` records `years_requested`, `years_loaded`, and `years_missing` separately and raises `FileNotFoundError` if any requested yearly NVD feed is absent (both by default and unconditionally under `--reproduce`; non-`--reproduce` exploratory runs must pass `--allow-missing-feeds` explicitly and still expose `years_missing`).
- **No Brier score:** Neither `CARVER-V`, `Δt`, nor `CVSS` emits a calibrated probability.

### 3A. Full Post-Publication Cohort (`n = 192,879`, `475` Strictly Post-Publication KEVs)

| Metric / Alert Budget *(Tie-Aware Expected)* | `Δt` Full Pipeline (`batch.py`) | `Δt` Structural `CARVER-V` (Raw Int) | `Δt` Structural Tempo (`-Δt`) | Baseline: Raw `CVSS` Base |
| :--- | :---: | :---: | :---: | :---: |
| **Ranking PR-AUC** (higher is better) | `0.00420` | `0.00770` | `0.00367` | **`0.01317`** |
| **Top-1% (`k = 1,929`)** — Recall / Precision / F1 | `1.47%` (`7.00`) · `0.363%` · `0.582%` | `4.36%` (`20.71`) · `1.073%` · `1.723%` | `1.37%` (`6.52`) · `0.338%` · `0.543%` | **`10.78%`** (`51.23`) · `2.656%` · `4.262%` |
| **Top-5% (`k = 9,644`)** — Recall / Precision / F1 | `5.84%` (`27.72`) · `0.287%` · `0.548%` | `21.22%` (`100.80`) · `1.045%` · `1.992%` | `5.18%` (`24.62`) · `0.255%` · `0.487%` | **`30.84%`** (`146.50`) · `1.519%` · `2.896%` |
| **Top-10% (`k = 19,288`)** — Recall / Precision / F1 | `21.10%` (`100.23`) · `0.520%` · `1.014%` | `40.08%` (`190.39`) · `0.987%` · `1.927%` | `10.91%` (`51.80`) · `0.269%` · `0.524%` | **`48.88%`** (`232.18`) · `1.204%` · `2.350%` |
| **Matched `CVSS >= 9.0` (`k = 20,121`, `10.43%`)** — Recall / Precision / F1 | `22.59%` (`107.32`) · `0.533%` · `1.042%` | `41.21%` (`195.76`) · `0.973%` · `1.901%` | `11.60%` (`55.08`) · `0.274%` · `0.535%` | **`51.16%`** (`243.00`) · `1.208%` · `2.360%` |
| **Structural SSVC `ACT`/`ATTEND` without intel** | `112` CVEs *(CVSS v4.0 `S:P` safety elevation only)* | — | — | — |

### 3B. Fixed Right-Censoring-Free Outcome Horizons (`published + horizon <= 2026-12-23`)

Because the full cohort suffers right-censoring for recently published CVEs, we evaluate strictly mature cohorts where every CVE had a complete observation window before `snapshot_date = 2026-12-23`:

| Horizon | Maturity Cutoff (`published <=`) | Mature CVEs (`n`) | Post-Pub KEVs in Window (Base Rate) | PR-AUC: Full Pipeline / `CARVER-V` / `-Δt` / `CVSS` | Top-5% Expected Recall: Full Pipeline / `CARVER-V` / `-Δt` / `CVSS` |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **`30d`** | `2026-11-23` | `173,555` | `262` (`0.1510%`) | `0.00264` / `0.00483` / `0.00223` / **`0.00926`** | `6.24%` / `21.74%` / `5.24%` / **`30.27%`** |
| **`90d`** | `2026-09-24` | `142,498` | `298` (`0.2091%`) | `0.00394` / `0.00711` / `0.00361` / **`0.01306`** | `5.69%` / `22.55%` / `5.27%` / **`30.25%`** |
| **`180d`** | `2026-06-26` | `109,024` | `287` (`0.2632%`) | `0.00477` / `0.00842` / `0.00434` / **`0.01495`** | `6.11%` / `22.21%` / `5.59%` / **`29.18%`** |

### 3C. Calibration-Set Overlap & Strictly Disjoint Cohort

Cross-checking against the `280`-case calibration split (`195` unique CVEs in `benchmarks/.cache/corpora.json`) finds **`84` overlapping CVEs** (including `12` strictly post-publication KEVs). Excluding all `84` overlapping calibration CVEs leaves **`192,795`** strictly disjoint CVEs (`463` post-pub KEVs, base rate `0.2402%`) with virtually identical conclusions:

| Strictly Disjoint Cohort (`n = 192,795`, `463` KEVs) | `Δt` Full Pipeline (`batch.py`) | `Δt` Structural `CARVER-V` | `Δt` Structural Tempo (`-Δt`) | Baseline: Raw `CVSS` Base |
| :--- | :---: | :---: | :---: | :---: |
| **Ranking PR-AUC** | `0.00416` | `0.00766` | `0.00363` | **`0.01292`** |
| **Top-5% (`k = 9,640`) Expected Recall** | `5.77%` | `21.68%` | `5.25%` | **`31.22%`** |
| **Matched `CVSS >= 9.0` (`k = 20,105`) Expected Recall** | `22.96%` | `41.81%` | `11.49%` | **`51.62%`** |

**Honest conclusion:** Across the full post-publication cohort, every right-censoring-free horizon (`30d`/`90d`/`180d`), and the strictly calibration-disjoint cohort, when stripped of threat intelligence (`KEV`, `EPSS`, `PoC`, CVSS `/E:*`) and target-specific repository/mission differences, neither `CARVER-V`, structural `-Δt`, nor the full production `batch.py` rank beats raw `CVSS` at prospectively ranking which newly disclosed CVEs will later enter CISA KEV. Moreover, in zero-intel mode, `batch.py`'s production sort prioritizes `pre_exploit_tempo_deficit` and `-Δt` ahead of `CARVER-V`, tracking closer to structural tempo (`0.00420`) than raw `CARVER-V` (`0.00770`). **Deliberate non-overfitting rule:** the default `batch.py` sort order is intentionally **NOT** tuned on this evaluation cohort; evaluating alternative sort orders or re-weighting tie-breakers requires a separate tuning split plus an independent confirmation split built on time-correct (day-0) snapshots. `delta-t` is an **operational decision-support layer** designed to fuse live threat intelligence (`KEV`/`EPSS`/`PoC`) + verified repository guardrails (`MT`, dependency reachability, HVA context) + standards-based SSVC — not a zero-intel KEV forecaster.

---

## 4. Stratified Splits: With Live Threat Intel vs. Structural-Only Ablation (`n = 4,400`)

In `run_benchmark.py --ablate-intel`, embedded CVSS `/E:*` temporal metrics are now stripped alongside `in_kev=False`, `has_poc=False`, and `epss=None` (`0` vectors stripped in Holdout; `10` vectors stripped in Bulk Replay):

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
- **Documented throughput microbenchmark (`temporal_split_2024.json`):** **`10,283.0 assessments/sec`** on a single core (`192,879` offline `assess_vulnerability()` calls in `18.76s`, precollected `MT4_CI_SERVICE` `RepoTelemetry`, zero network I/O, Python `3.15.2` on macOS arm64, `0` errors). Multi-core census throughput (`~62k/sec` on 8 cores) measures the same offline precollected-telemetry scoring kernel — not live GitHub API or AST repo scanning latency.

---

## 6. Empirical Tempo Calibration Feasibility Study (`benchmarks/empirical_tempo_study.py`)

Before expanding `tau_A` calibration claims in `v0.4.0`, we ran an empirical feasibility spike (`benchmarks/results/empirical_tempo_study.json`) across all **`1,867`** matched CISA KEV + NVD 2.0 vulnerabilities — focusing on the **`960`** modern post-KEV-launch CVEs (`nvd_published >= 2022-01-01`) to eliminate pre-2021 backfill bias.

> **Key Caveats & Hardening (Findings 1E–1F):**
> 1. CISA KEV `dateAdded` is a *delayed public cataloging date*, NOT the timestamp of first observed wild exploitation or PoC release.
> 2. Current NVD 2.0 feeds are point-in-time metadata (not day-0 publication snapshots).
> 3. **Zero KEV-CWE or `/E:*` leakage in strict disclosure-time correlation:** Missing NVD CWEs (`29` modern KEVs) are scored strictly as `CWE-UNKNOWN` — avoiding **`8`** KEV-catalog CWE fallbacks — and **`19`** vectors with embedded CVSS `/E:*` metrics are stripped prior to `assess_vulnerability()`. The KEV-CWE-enriched family breakdown is isolated separately in `modern_cohort_by_cwe_family_retrospective_kev_enriched` strictly as retrospective descriptive metadata.

| Modern Cohort (`nvd_published >= 2022-01-01`, NVD-Only CWE) | `n` | Zero-Day / Pre-NVD (`lag <= 0d`) | `<= 7d` | `<= 30d` | Median Lag | IQR (`p25–p75`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **All Modern KEVs** | `960` | `26.67%` | `50.94%` | `65.73%` | **`7.0d`** | `0.0d – 69.0d` |
| **Ransomware = Known** vs. **Unknown** | `161` / `799` | `24.84%` / `27.03%` | `50.31%` / `51.06%` | `69.57%` / `64.96%` | `7.0d` / `7.0d` | `1–44d` / `0–72.5d` |
| **CVSS `AV:N` (Network)** | `752` | `22.21%` | `48.14%` | `64.89%` | `8.0d` | `1.0d – 69.5d` |
| **CVSS `AV:L` (Local — OS/Browser 0-days)** | `188` | **`45.74%`** | `63.83%` | `71.81%` | **`1.0d`** | `0.0d – 50.25d` |
| **CWE Family: `memory-safety`** *(NVD-only)* | `204` | **`45.59%`** | `67.16%` | `76.96%` | **`1.0d`** | `0.0d – 21.5d` |
| **CWE Family: `injection-rce`** *(NVD-only)* | `210` | `13.81%` | `42.38%` | `59.52%` | `11.5d` | `2.0d – 91.0d` |
| **CWE Family: `generic`** *(includes 29 `CWE-UNKNOWN`)* | `66` | `34.85%` | `56.06%` | `68.18%` | `5.0d` | `0.0d – 44.25d` |
| **CWE Family: `client-web`** *(NVD-only)* | `38` | `10.53%` | `26.32%` | `34.21%` | `155.0d` | `6.5d – 337.25d` |

- **Strict Disclosure-Time `tau_a_minutes` vs. NVD→KEV Lag Spearman Rank Correlation:** **`r_s = -0.2215`** across all `960` modern KEVs (**`r_s = -0.0462`** on strictly post-disclosure `lag > 0d` KEVs; `29` missing NVD CWEs scored as `CWE-UNKNOWN`, `8` KEV-CWE fallbacks avoided, `19` CVSS `/E:*` metrics stripped). The negative overall correlation is driven by `AV:L` / `memory-safety` browser and OS vulnerabilities that score slower `tau_a` structurally at disclosure yet enter NVD disproportionately as already-exploited 0-days (`45%+` at `lag <= 0d`).
- **Feasibility Verdict:** Public NVD + CISA KEV timestamps **cannot** empirically fit minute- or hour-scale attacker clocks (`tau_A`). Fitting true attacker timelines requires commercial first-observed-exploitation sensor feeds (GreyNoise/Shadowserver/VulnCheck), PoC commit timestamps, and survival-censored non-KEV observations. Accordingly, `v0.4.0+` preserves honest ordinal framing for `tau_A` and focuses operational measurement on the **defender side**, where organizations *can* measure real deployment and containment latency (`--tau-d-minutes`, `.delta-t.toml`, and 5-tier `mt_evidence_level`).

---

## 7. Reproducing & Common Manifest Verification

Snapshot SHA-256 digests and byte sizes for both the stratified `corpora.json` and the cached `census_feeds` (`cisa_kev.json`, `nvd_has_kev.json`, `nvdcve-2.0-2024..2026.json.gz`) are pinned consistently across [`benchmarks/results/corpus_manifest.json`](results/corpus_manifest.json), [`benchmarks/results/temporal_split_2024.json`](results/temporal_split_2024.json), and [`benchmarks/results/empirical_tempo_study.json`](results/empirical_tempo_study.json). Pass `--reproduce` to enforce strict manifest verification: both `run_temporal_split.py` and `empirical_tempo_study.py` fail loudly (`ValueError` / `RuntimeError`) if **any** loaded source file has no SHA-256 entry in `corpus_manifest.json` or if any hash mismatches, and `run_temporal_split.py` always fails closed (`FileNotFoundError`) if any requested yearly NVD feed is missing (`--allow-missing-feeds` is strictly forbidden under `--reproduce`):

```bash
# 1. Stratified splits (with live intel vs structural-only ablation with /E:* stripping)
PYTHONPATH=src python3 benchmarks/run_benchmark.py --split holdout --reproduce --out benchmarks/results/holdout_final.json
PYTHONPATH=src python3 benchmarks/run_benchmark.py --split holdout --ablate-intel --reproduce --out benchmarks/results/holdout_ablated.json
PYTHONPATH=src python3 benchmarks/run_benchmark.py --split bulk_replay --ablate-intel --reproduce --out benchmarks/results/bulk_replay_4000_ablated.json

# 2. Retrospective time-cohort structural-only evaluation (zero threat intel, dynamic years, fixed horizons, disjoint check)
PYTHONPATH=src python3 benchmarks/run_temporal_split.py --cutoff 2024-01-01 --reproduce --out benchmarks/results/temporal_split_2024.json

# 3. Empirical tempo calibration feasibility study (strict NVD-only CWE + /E:* stripping)
PYTHONPATH=src python3 benchmarks/empirical_tempo_study.py --reproduce

# 4. Benchmark integrity unit tests (zero network, zero large caches)
PYTHONPATH=src python3 -m unittest tests/test_benchmarks_integrity.py -q
```
