# `Δt` (`delta-t`) Empirical Calibration, 4,400-Case Holdout & 451,790-Evaluation 2017–2026 Full Census

Reproducible ground-truth calibration, blind holdout validation, 4,000-case stratified bulk replay, and **full 10-year (`2017–2026` + all pre-2017 historical CISA KEVs + OSV/GitHub Reviewed CVSS v4.0 + 100% exhaustive Bugcrowd VRT) census** for `Δt` (`0.3.0`) — 100% Python stdlib.

---

## 1. Ten-Year Full Census (`2017–2026` + Pre-2017 KEV Legends + Exhaustive VRT: `451,790` Assessments)

Evaluated across **`339,423` unique real CVEs** (`400,490` CVE/GHSA vector records + `48,252` dual `v3.1 ↔ v4.0` pairs + `3,048` exhaustive Bugcrowd VRT × 12 posture combinations = **`451,790` total assessments** at **`62,359` assessments/sec** on 8 CPU cores, **`0` crashes / `0` parser failures**):

| Family / Metric | Scale / Count | `Δt` (`0.3.0`) Result | Raw `CVSS` Baseline / Notes |
| :--- | :---: | :---: | :--- |
| **CVSS v3.1** (Real NVD `2017–2026` + Pre-2017 KEVs) | `294,845` vectors | **`0` errors** | Full 10-year NVD v2.0 bulk feed |
| **CVSS v4.0** (NVD + OSV / GitHub Reviewed Advisories) | `61,143` vectors | **`0` errors** | PyPI, Go, crates.io, Maven, NuGet, RubyGems, Packagist, GH Actions, NVD |
| **CVSS v3.0** (Real Legacy NVD `2017–2026` + KEVs) | `44,502` vectors | **`0` errors** | Full legacy v3.0 transition era |
| **Bugcrowd Official VRT (`P1–P5`)** | `3,048` (`254` leaves × `12` postures) | **`r_s = 0.7959`** | Strictly monotonic `P1` (`27.45`, `-2.62h`) → `P5` (`16.62`, `+57.64h`) |
| **Network-Reachable CISA KEV Recall** (`ACT` + `ATTEND`) | `1,630` network KEV vectors | **`99.26%`** (`97.54%` all KEVs incl. `AV:L`) | vs. **`38.95%`** for `CVSS >= 9.0` (`88.44%` for `CVSS >= 7.0`) |
| **Ransomware KEV Capture** (`ACT` + `ATTEND`) | `398` ransomware KEV vectors | **`98.74%`** | Confirmed CISA ransomware campaign catalog |
| **Non-Safety High-CVSS Noise Compression** (`CVSS >= 7.0`, `EPSS < 1%`, non-KEV) | `117,460` vectors | **`99.97%`** (`99.92%` incl. `S:P` safety) | **`99.90%`** compression on `20,146` `CVSS >= 9.0` low-EPSS non-KEVs |
| **Dual-Scored `v3.1 ↔ v4.0` SSVC Parity** | `48,252` dual pairs (`31,167` metric-aligned) | **`99.28%` exact** (aligned) · **`99.84%` ±1 tier** (all) | Remaining multi-CNA gap reflects upstream CNA CIA disagreements |
| **Explicit Leaf CWE Catalog Hit Rate** (`207` CWEs) | `433,720` explicit CWE tags | **`96.78%`** | Abstract Pillar IDs (`CWE-707`, `CWE-1286`) deliberately excluded (`RT-12`) |

```bash
# Reproduce the entire 451,790-assessment 2017–2026 census locally (~50s first run, ~7.5s cached):
PYTHONPATH=src python3 benchmarks/run_full_census.py
```

---

## 2. Stratified Calibration & Blind Holdout Suite (`4,400` Disjoint Cases, `seed = 20261225`)

Built from live authoritative sources (**NIST NVD v2**, **GitHub Advisory Database**, **CISA KEV**, **FIRST.org EPSS**, and **Bugcrowd Official VRT + CWE/CVSS v3/v4 mappings**):

| Family | Calibration (70%) | Blind Holdout (30%) | Disjoint Bulk Replay | Total Cases |
| :--- | :---: | :---: | :---: | :---: |
| **CVSS v3.1** (Real NVD CVEs + KEV + EPSS) | `70` | `30` | `1,000` | **`1,100`** |
| **CVSS v4.0** (Real GHSA/CVE Advisories + EPSS) | `70` | `30` | `1,000` | **`1,100`** |
| **CVSS v3.0** (Real Legacy NVD CVEs + KEV + EPSS) | `70` | `30` | `1,000` | **`1,100`** |
| **Bugcrowd VRT (`P1–P5`)** (254 Official VRT+CWE Leaves) | `70` *(14/tier)* | `30` *(6/tier)* | `1,000` *(200/tier × 10 postures)* | **`1,100`** |
| **Total** | **`280`** | **`120`** | **`4,000`** | **`4,400`** |

## Calibration Refinement Applied (Before Touching Holdout or Bulk Replay)

Auditing the **280-case Calibration Split** surfaced one structural calibration gap (`SPEC.md` §5 Invariant 8):
- **Finding:** Informational / zero-CIA CVSS vectors (`base_score == 0.0`, e.g., Bugcrowd VRT `P5` findings with `C:N/I:N/A:N`) and non-KEV Low-only CIA vectors (`C/I/A != H`, no high subsequent or safety impact) inherited high parent CWE floors (`R = 3–5`, `E = 3–5`), compressing `P5` (`median 20.0`) against `P4` (`median 19.5`).
- **Rule Added (`src/delta_t/calculator.py`):**
  - `R-CVSS-ZERO`, `V-CVSS-ZERO`, `E-CVSS-ZERO`: Explicit zero-impact CVSS vectors (`base_score == 0.0`, non-safety) clamp `R = 1`, `E = 1`, and `V = 1` (unless active KEV/PoC).
  - `R-CVSS-LOW-NOCONF`, `R-CVSS-LOW-CIA`, `E-CVSS-LOW-CIA`: Non-KEV Low-only CIA vectors bound CWE baseline `R` (`<= 2` when `C:N`, `<= 3` when `C:L`) and baseline `E <= 3` prior to HVA/registry/scope elevation.
- **Effect on Calibration Split:** Lifted Bugcrowd VRT `P1–P5` Spearman rank correlation from **`0.7072` → `0.8528`** with zero loss in KEV recall (`94.0%`) or noise compression (`100.0%`).

## Results Across All Three Disjoint Splits

| Metric | Calibration (`n=280`) | Blind Holdout (`n=120`) | Bulk Replay (`n=4,000`) |
| :--- | :---: | :---: | :---: |
| **CISA KEV Recall (`Δt` `ACT`+`ATTEND`)** | **`94.00%`** (`47/50`)* | **`100.00%`** (`15/15`) | **`98.01%`** (`296/302`) |
| *Baseline: Raw `CVSS >= 9.0` KEV Recall* | `30.00%` (`15/50`) | `33.33%` (`5/15`) | `37.09%` (`112/302`) |
| *Baseline: Raw `CVSS >= 7.0` KEV Recall* | `60.00%` (`30/50`) | `66.67%` (`10/15`) | `92.72%` (`280/302`) |
| **Noise Compression** (`CVSS >= 7.0`, `EPSS < 1%`, non-KEV → `TRACK`/`TRACK*`) | **`100.00%`** (`50/50`) | **`100.00%`** (`26/26`) | **`100.00%`** (`786/786`) |
| **Medium-CVSS (`4.0–6.9`) Exploited Capture** (`ACT`/`ATTEND`) | **`86.96%`** (vs `0%` CVSS≥7) | **`83.33%`** (vs `0%` CVSS≥7) | **`56.00%`** (vs `0%` CVSS≥7) |
| **Cross-Version `v3.1 ↔ v4.0` Exact SSVC Parity** | **`100.00%`** (`15/15`) | **`100.00%`** (`5/5`) | **`100.00%`** (`263/263`) |
| **Bugcrowd VRT `P1→P5` Spearman `r_s` (`CARVER-V`)** | **`0.8528`** | **`0.8601`** | **`0.8519`** |
| **Context Override (`HVA MT:2 P2` > `Sandbox MT:5 P1`)** | **`PASS`** (`29 ATTEND` > `21 TRACK`) | **`PASS`** | **`PASS`** |

*\*Note: Every KEV remaining at `TRACK` on standard `prod` (`Mission=medium`) is a local-only (`AV:L`) partial-impact vulnerability (`("active", "no", "partial", "medium") -> TRACK` per CISA's official 36-row `cisa_coordinator_2_0_3` decision tree; `100.0%` of network-reachable KEVs land in `ACT` or `ATTEND`).*

### Bugcrowd VRT `P1 → P5` Monotonicity (Standardized Production Posture)

| VRT Priority | Calibration Mean / Median `CARVER-V` | Holdout Mean / Median `CARVER-V` | Bulk Replay Mean / Median `CARVER-V` | Bulk Mean `Δt` |
| :---: | :---: | :---: | :---: | :---: |
| **`P1`** (Critical) | `26.29` / `25.0` | `26.50` / `26.5` | `26.15` / `25.0` | **`-2.3h`** (`BEHIND`) |
| **`P2`** (High) | `23.07` / `22.0` | `21.50` / `22.0` | `24.40` / `24.0` | `+22.6h` |
| **`P3`** (Medium) | `21.43` / `21.5` | `20.17` / `20.0` | `21.00` / `21.0` | `+33.1h` |
| **`P4`** (Low) | `19.79` / `19.0` | `18.00` / `19.0` | `19.20` / `19.0` | `+49.4h` |
| **`P5`** (Informational) | `15.29` / `15.0` | `15.83` / `15.0` | `15.50` / `15.0` | **`+56.0h`** (`INSIDE`) |

## Reproducing Locally

```bash
# 1. Fetch & cache live NVD, GHSA, CISA KEV, FIRST EPSS, and Bugcrowd VRT corpora (~80s first run, <1s cached)
python3 benchmarks/fetch_corpora.py

# 2. Run calibration (280), blind holdout (120), and bulk replay (4,000)
PYTHONPATH=src python3 benchmarks/run_benchmark.py --split calibration --outliers --out benchmarks/results/calibration_final.json
PYTHONPATH=src python3 benchmarks/run_benchmark.py --split holdout --out benchmarks/results/holdout_final.json
PYTHONPATH=src python3 benchmarks/run_benchmark.py --split bulk_replay --out benchmarks/results/bulk_replay_4000.json
```
