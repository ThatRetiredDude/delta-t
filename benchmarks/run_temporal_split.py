#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Retrospective time-cohort structural-only benchmark for Δt (zero threat-intel leakage).

HONEST METHODOLOGY & LEAKAGE DISCLOSURE:
  - Evaluation classification: **Retrospective time-cohort evaluation using current NVD metadata**
    (NOT an immutable day-0 NVD publication snapshot). Current NVD 2.0 feeds (`nvdcve-2.0-YYYY.json.gz`)
    may reflect post-disclosure CVSS vector or CWE analyst revisions after initial CVE publication.
  - Cutoff date: 2024-01-01 (configurable via --cutoff YYYY-MM-DD).
  - Year range: Derived dynamically from cutoff year through observation snapshot year (`cisa_kev.json`
    `dateReleased`), or overridden via `--years`. Note that NVD 2.0 yearly feeds are partitioned by
    CVE-ID year, so the cohort covers CVEs in those yearly feeds published in `[cutoff, snapshot_date]`.
  - Strict post-publication KEV label (Finding 1B):
      * KEV entries with `dateAdded <= published` (pre-NVD or same-day zero-day catalogings) are
        EXCLUDED from the prospective cohort and counted explicitly (`excluded_pre_or_same_day_kev_count`).
      * Only strictly post-publication KEV additions (`dateAdded > published`) count as positive labels.
  - Fixed right-censoring-free outcome horizons (Finding 1C):
      * Alongside the full post-publication cohort, we evaluate exact fixed horizons (`30d`, `90d`,
        `180d` after `published`) strictly over mature CVEs with `published + horizon_days <= snapshot_date`.
  - Scorer inputs (Finding 1D):
      * STRICTLY disclosure-time structural signals only: CVSS vector with embedded temporal/exploit-
        maturity metrics (`/E:*`, `/RL:*`, `/RC:*`) stripped, NVD CWEs, and standardized production posture.
      * `in_kev=False`, `has_poc=False`, `epss=None` are forced — zero post-disclosure threat intel.
  - Tie-aware expected ranking metrics (Claude P2-3):
      * Both `_metrics_at_k` and `_pr_auc` compute exact analytical expectations over uniform random
        tie-breaking within score tie groups (100% invariant to input ordering).
      * Raw integer `CARVER-V` (`delta_t_structural_carver`) is evaluated cleanly without hidden
        `+ 1/tau_a` tie-breaking, alongside `-delta_t` (`delta_t_structural_tempo`), the ACTUAL
        production `batch.py` composite rank (`delta_t_full_pipeline_rank`), and `baseline_cvss_base`.
  - Calibration-set overlap disclosure (Finding 1G):
      * Computes exact CVE intersection with `benchmarks/.cache/corpora.json` (`calibration` split)
        and reports strictly disjoint cohort metrics alongside full cohort metrics.
  - Explicit Provenance Disclosure:
      * The 207-CWE prior table (`src/delta_t/cwe.py`) is hand-authored domain expertise (not fitted
        to the NVD/KEV corpus); the `0.3.0` zero/low-CIA clamp rules (`R/V/E-CVSS-ZERO/LOW`) were
        calibrated on the 280-case calibration split (`seed=20261225`).
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from delta_t.batch import _OODA_RANK, _SSVC_RANK  # noqa: E402
from delta_t.calculator import assess_vulnerability  # noqa: E402
from delta_t.repo_intel import collect_repo_telemetry  # noqa: E402

FEED_CACHE = Path.home() / ".cache" / "delta-t" / "census_feeds"
CORPORA_DEFAULT_PATH = Path(__file__).resolve().parent / ".cache" / "corpora.json"
RESULTS_DIR = Path(__file__).resolve().parent / "results"
MANIFEST_PATH = RESULTS_DIR / "corpus_manifest.json"
_CWE_RE = re.compile(r"^CWE-(\d+)$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_STRIPPED_TEMPORAL_KEYS = frozenset({"E", "RL", "RC"})


def strip_cvss_exploit_maturity(vec: str) -> Tuple[str, bool]:
    """Strip embedded CVSS temporal / exploit-maturity tokens (`/E:*`, `/RL:*`, `/RC:*`).

    Preserves all CVSS v3.0, v3.1, and v4.0 base, environmental, supplemental, and trailing
    `MT:*` metrics in their original order.

    Returns:
        `(cleaned_vector, stripped_defined)` where `stripped_defined` is True iff at least one
        stripped temporal/exploit-maturity metric carried a defined (non-`X`) value such as
        `E:A`, `E:P`, `E:H`, `E:F`, `E:U`, `RL:O/T/W/U`, or `RC:U/R/C`.
    """
    if not vec or "/" not in vec:
        return vec, False

    kept_parts: List[str] = []
    stripped_defined = False
    for token in vec.strip().split("/"):
        if ":" in token:
            key_raw, val_raw = token.split(":", 1)
            key = key_raw.strip().upper()
            val = val_raw.strip().upper()
            if key in _STRIPPED_TEMPORAL_KEYS:
                if val and val != "X":
                    stripped_defined = True
                continue
        kept_parts.append(token)
    return "/".join(kept_parts), stripped_defined


def derive_nvd_years(
    cutoff_date: date,
    snapshot_date: date,
    explicit_years: Optional[Sequence[int]] = None,
) -> Tuple[int, ...]:
    """Derive NVD feed year range dynamically from cutoff year through snapshot end year."""
    if explicit_years:
        return tuple(sorted({int(y) for y in explicit_years}))
    end_year = max(cutoff_date.year, snapshot_date.year)
    return tuple(range(cutoff_date.year, end_year + 1))


def _parse_iso_date(raw: Optional[str]) -> Optional[date]:
    s = str(raw or "").strip()
    if len(s) < 10:
        return None
    try:
        return date.fromisoformat(s[:10])
    except ValueError:
        return None


def _derive_snapshot_date(kev_data: Dict[str, Any]) -> date:
    """Derive observation snapshot date from CISA KEV `dateReleased` (fallback: max `dateAdded`)."""
    rel = _parse_iso_date(kev_data.get("dateReleased"))
    if rel is not None:
        return rel
    dates = [
        d for v in (kev_data.get("vulnerabilities") or [])
        if (d := _parse_iso_date(v.get("dateAdded"))) is not None
    ]
    if dates:
        return max(dates)
    return datetime.now(timezone.utc).date()


def _extract_nvd_vector_and_cwes(cve_obj: Dict[str, Any]) -> Tuple[Optional[str], List[str]]:
    metrics = cve_obj.get("metrics") or {}
    vec: Optional[str] = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        arr = metrics.get(key) or []
        if arr and isinstance(arr, list):
            cdata = (arr[0] or {}).get("cvssData") or {}
            vstr = cdata.get("vectorString")
            if isinstance(vstr, str) and vstr.startswith("CVSS:"):
                vec = vstr.strip()
                break
    cwes: List[str] = []
    for w in cve_obj.get("weaknesses") or []:
        for desc in (w or {}).get("description") or []:
            val = str((desc or {}).get("value") or "").strip().upper()
            if _CWE_RE.fullmatch(val) and val not in cwes:
                cwes.append(val)
    return vec, cwes


def _load_calibration_cves(corpora_path: Path) -> Tuple[Set[str], int]:
    """Return `(unique_calibration_cve_ids, total_calibration_rows)` from `corpora.json`."""
    data = json.loads(corpora_path.read_text(encoding="utf-8"))
    cal = data.get("calibration") or {}
    cves: Set[str] = set()
    total_rows = 0
    for items in cal.values():
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            total_rows += 1
            for field in ("cve_id", "id"):
                val = str(item.get(field) or "").strip().upper()
                if _CVE_RE.fullmatch(val):
                    cves.add(val)
                    break
    return cves, total_rows


def _group_scores_desc(y_true: Sequence[int], scores: Sequence[Any]) -> List[Tuple[int, int]]:
    """Aggregate `(group_size, group_positives)` in strictly descending order of score."""
    groups: Dict[Any, List[int]] = defaultdict(lambda: [0, 0])
    for score, label in zip(scores, y_true, strict=True):
        bucket = groups[score]
        bucket[0] += 1
        if label:
            bucket[1] += 1
    return [
        (cnt[0], cnt[1])
        for _, cnt in sorted(groups.items(), key=lambda kv: kv[0], reverse=True)
    ]


def _pr_auc(y_true: Sequence[int], scores: Sequence[Any]) -> float:
    """Compute exact tie-aware expected Average Precision (PR-AUC) in pure stdlib Python.

    For a tie group of size `m` containing `p` positives, preceded by `c` items (`t` positives),
    the exact analytical expectation of step-wise Average Precision over all uniform random
    permutations within each tie group is:

        (1 / P) * sum_{j=1..m} (p / m) * (t + 1 + (j - 1) * (p - 1) / (m - 1)) / (c + j)

    (simplifying to `(t + 1) / (c + 1)` when `m == 1, p == 1`, and `0` when `p == 0`).
    This formula is 100% invariant to arbitrary input ordering of tied items.
    """
    total_pos = sum(1 for y in y_true if y)
    if total_pos == 0 or not y_true:
        return 0.0
    ap = 0.0
    seen_items = 0
    seen_pos = 0
    for m, p in _group_scores_desc(y_true, scores):
        if p > 0:
            if m == 1:
                ap += (seen_pos + 1) / (seen_items + 1)
            else:
                q = (p - 1) / (m - 1)
                prob_pos = p / m
                base = seen_pos + 1.0 - q
                grp_sum = 0.0
                for j in range(1, m + 1):
                    grp_sum += (base + j * q) / (seen_items + j)
                ap += prob_pos * grp_sum
        seen_items += m
        seen_pos += p
    return ap / total_pos


def _metrics_at_k(y_true: Sequence[int], scores: Sequence[Any], k: int) -> Dict[str, Any]:
    """Compute exact tie-aware expected Top-k classification metrics.

    When a tie group of `m` items (`p` positives) straddles the top-`k` boundary with `r`
    remaining slots (`0 < r < m`), adds the exact hypergeometric expectation `r * (p / m)`
    true positives rather than depending on corpus ordering.
    """
    n = len(y_true)
    if n == 0:
        return {
            "alert_volume_k": 0,
            "alert_rate_pct": 0.0,
            "tp": 0.0,
            "fp": 0.0,
            "fn": 0.0,
            "precision_pct": 0.0,
            "recall_pct": 0.0,
            "f1_pct": 0.0,
            "fpr_pct": 0.0,
            "fnr_pct": 0.0,
            "boundary_tie_group_size": 0,
        }
    k = max(1, min(k, n))
    total_pos = sum(1 for y in y_true if y)
    total_neg = n - total_pos

    selected = 0
    tp = 0.0
    boundary_tie_group_size = 0
    for m, p in _group_scores_desc(y_true, scores):
        if selected + m <= k:
            tp += float(p)
            selected += m
            if selected == k:
                break
        else:
            r = k - selected
            tp += r * (p / m)
            boundary_tie_group_size = m
            break

    fp = float(k) - tp
    fn = float(total_pos) - tp
    prec = tp / k if k else 0.0
    rec = tp / total_pos if total_pos else 0.0
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0.0 else 0.0
    fpr = fp / total_neg if total_neg else 0.0
    fnr = fn / total_pos if total_pos else 0.0
    return {
        "alert_volume_k": k,
        "alert_rate_pct": round(k / n * 100.0, 2),
        "tp": round(tp, 2),
        "fp": round(fp, 2),
        "fn": round(fn, 2),
        "precision_pct": round(prec * 100.0, 3),
        "recall_pct": round(rec * 100.0, 2),
        "f1_pct": round(f1 * 100.0, 3),
        "fpr_pct": round(fpr * 100.0, 2),
        "fnr_pct": round(fnr * 100.0, 2),
        "boundary_tie_group_size": boundary_tie_group_size,
    }


def full_pipeline_rank_key(assessment: Any) -> Tuple[int, int, int, float, int, float]:
    """Return the exact higher-is-more-urgent sort key matching `delta_t.batch.assess_batch_report`.

    Production `batch.py` sorts ascending by:
      `(-_SSVC_RANK, 0 if pre_exploit_tempo_deficit else 1, -_OODA_RANK, delta_t_minutes, -raw_total, -cvss.base_score)`.
    Descending order on this returned tuple is 100% equivalent.
    """
    cv = assessment.carver_v
    return (
        _SSVC_RANK[cv.ssvc_decision],
        1 if cv.pre_exploit_tempo_deficit else 0,
        _OODA_RANK[cv.ooda.status] if cv.ooda else 0,
        -(float(cv.ooda.delta_t_minutes) if cv.ooda else 0.0),
        int(cv.raw_total),
        float(assessment.cvss.base_score),
    )


def build_fixed_horizon_labels(
    pub_dates: Sequence[date],
    kev_add_dates: Sequence[Optional[date]],
    snapshot_date: date,
    horizon_days: int,
) -> Tuple[List[int], List[int]]:
    """Return `(mature_indices, y_horizon)` for a right-censoring-free outcome horizon.

    Includes only CVEs with `published + horizon_days <= snapshot_date`.
    Marks a CVE positive (`1`) iff it entered KEV strictly after publication and within the
    horizon (`published < dateAdded <= published + horizon_days`).
    """
    delta = timedelta(days=horizon_days)
    mature_indices: List[int] = []
    y_horizon: List[int] = []
    for idx, (pub_d, add_d) in enumerate(zip(pub_dates, kev_add_dates, strict=True)):
        horizon_end = pub_d + delta
        if horizon_end > snapshot_date:
            continue
        mature_indices.append(idx)
        is_pos = 1 if (add_d is not None and pub_d < add_d <= horizon_end) else 0
        y_horizon.append(is_pos)
    return mature_indices, y_horizon


def _evaluate_rankers(
    y_true: Sequence[int],
    score_columns: Dict[str, Sequence[Any]],
    cvss_scores: Sequence[float],
) -> Dict[str, Any]:
    n = len(y_true)
    total_kev = sum(1 for y in y_true if y)
    cvss9_count = sum(1 for c in cvss_scores if c >= 9.0)
    cvss9_kev = sum(1 for c, y in zip(cvss_scores, y_true, strict=True) if c >= 9.0 and y)

    k_buckets = {
        "top_1_pct": max(1, int(round(n * 0.01))) if n else 0,
        "top_5_pct": max(1, int(round(n * 0.05))) if n else 0,
        "top_10_pct": max(1, int(round(n * 0.10))) if n else 0,
        "matched_cvss_ge_9_volume": max(1, min(cvss9_count, n)) if n else 0,
    }

    pr_auc = {
        name: round(_pr_auc(y_true, scores), 5)
        for name, scores in score_columns.items()
    }
    equal_volume: Dict[str, Any] = {}
    for label, k in k_buckets.items():
        equal_volume[label] = {
            name: _metrics_at_k(y_true, scores, k)
            for name, scores in score_columns.items()
        }

    return {
        "population": {
            "evaluated_cves": n,
            "strictly_post_publication_kevs": total_kev,
            "base_rate_pct": round(total_kev / n * 100.0, 4) if n else 0.0,
            "cvss_ge_9_count": cvss9_count,
            "cvss_ge_9_kev_hits": cvss9_kev,
        },
        "ranking_pr_auc": pr_auc,
        "equal_alert_volume_comparison": equal_volume,
    }


def _verify_against_manifest(
    source_files: Dict[str, Dict[str, Any]],
    manifest_path: Path = MANIFEST_PATH,
) -> None:
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing corpus manifest: {manifest_path}")
    if not source_files:
        raise ValueError("Cannot verify --reproduce against manifest: no source files were loaded.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_feeds = manifest.get("census_feeds") or {}
    expected_corpora = manifest.get("corpora_json") or {}
    for fname, meta in source_files.items():
        actual_sha = str(meta.get("sha256") or "").strip()
        if fname == "corpora.json":
            exp_sha = str(expected_corpora.get("sha256") or "").strip()
        else:
            exp_sha = str((expected_feeds.get(fname) or {}).get("sha256") or "").strip()
        if not exp_sha:
            raise ValueError(
                f"Unrecorded source file for --reproduce: {fname!r} has no SHA-256 entry in {manifest_path}"
            )
        if not actual_sha or actual_sha != exp_sha:
            raise RuntimeError(
                f"Feed drift detected for --reproduce on {fname}: actual sha256={actual_sha!r} != manifest sha256={exp_sha!r}"
            )


def run_temporal_split(
    cutoff: str = "2024-01-01",
    years: Optional[Sequence[int]] = None,
    feed_cache: Optional[Path] = None,
    corpora_path: Optional[Path] = None,
    horizons: Tuple[int, ...] = (30, 90, 180),
    reproduce: bool = False,
    allow_missing_feeds: bool = False,
    manifest_path: Optional[Path] = None,
) -> Dict[str, Any]:
    from run_benchmark import _build_fixture_repos

    cache_dir = Path(feed_cache) if feed_cache is not None else FEED_CACHE
    cutoff_date = _parse_iso_date(cutoff)
    if cutoff_date is None:
        raise ValueError(f"Invalid cutoff date (expected YYYY-MM-DD): {cutoff!r}")

    kev_path = cache_dir / "cisa_kev.json"
    if not kev_path.is_file():
        raise FileNotFoundError(f"Missing cached CISA KEV catalog: {kev_path}")
    kev_bytes = kev_path.read_bytes()
    kev_data = json.loads(kev_bytes.decode("utf-8"))
    snapshot_date = _derive_snapshot_date(kev_data)

    # Full KEV date map (all KEVs, regardless of cutoff, so pre-NVD/zero-day entries are never missed)
    kev_date_by_cve: Dict[str, date] = {}
    for v in kev_data.get("vulnerabilities") or []:
        cid = str(v.get("cveID") or "").strip().upper()
        d_add = _parse_iso_date(v.get("dateAdded"))
        if cid and d_add is not None:
            kev_date_by_cve[cid] = d_add

    resolved_years = derive_nvd_years(cutoff_date, snapshot_date, explicit_years=years)

    source_files: Dict[str, Dict[str, Any]] = {
        "cisa_kev.json": {
            "sha256": hashlib.sha256(kev_bytes).hexdigest(),
            "size_bytes": len(kev_bytes),
            "catalog_version": kev_data.get("catalogVersion"),
            "date_released": kev_data.get("dateReleased"),
        }
    }

    # Load optional calibration corpus for overlap check (Finding 1G)
    resolved_corpora = Path(corpora_path) if corpora_path is not None else CORPORA_DEFAULT_PATH
    calibration_cves: Set[str] = set()
    calibration_total_rows = 0
    corpora_loaded = False
    if resolved_corpora.is_file():
        corpora_bytes = resolved_corpora.read_bytes()
        source_files["corpora.json"] = {
            "sha256": hashlib.sha256(corpora_bytes).hexdigest(),
            "size_bytes": len(corpora_bytes),
        }
        calibration_cves, calibration_total_rows = _load_calibration_cves(resolved_corpora)
        corpora_loaded = True

    years_requested = list(resolved_years)
    years_loaded: List[int] = []
    years_missing: List[int] = [
        yr for yr in resolved_years if not (cache_dir / f"nvdcve-2.0-{yr}.json.gz").is_file()
    ]
    if years_missing and (reproduce or not allow_missing_feeds):
        missing_files = ", ".join(f"nvdcve-2.0-{yr}.json.gz" for yr in years_missing)
        raise FileNotFoundError(
            f"Missing requested yearly NVD feed(s) in {cache_dir}: {missing_files}. "
            "Pass --allow-missing-feeds for non---reproduce exploratory runs."
        )

    records: List[Tuple[str, date, str, List[str], Optional[date]]] = []
    seen_cves: Set[str] = set()
    total_with_cvss_ge_cutoff = 0
    excluded_post_snapshot_cve_count = 0
    excluded_pre_nvd_kev_count = 0
    excluded_same_day_kev_count = 0
    vectors_with_exploit_maturity_stripped = 0

    for yr in resolved_years:
        p = cache_dir / f"nvdcve-2.0-{yr}.json.gz"
        if not p.is_file():
            continue
        years_loaded.append(yr)
        raw_gz = p.read_bytes()
        source_files[p.name] = {
            "sha256": hashlib.sha256(raw_gz).hexdigest(),
            "size_bytes": len(raw_gz),
        }
        with gzip.open(p, "rt", encoding="utf-8") as fh:
            data = json.load(fh)
        for wrap in data.get("vulnerabilities") or []:
            cve = (wrap or {}).get("cve") or {}
            cid = str(cve.get("id") or "").strip().upper()
            pub_d = _parse_iso_date(cve.get("published"))
            if not cid or pub_d is None or pub_d < cutoff_date or cid in seen_cves:
                continue
            if str(cve.get("vulnStatus") or "").upper() == "REJECTED":
                continue
            raw_vec, cwes = _extract_nvd_vector_and_cwes(cve)
            if not raw_vec:
                continue
            seen_cves.add(cid)
            total_with_cvss_ge_cutoff += 1

            # Exclude CVEs published after the KEV observation snapshot date
            if pub_d > snapshot_date:
                excluded_post_snapshot_cve_count += 1
                continue

            # Finding 1B: Separate pre-NVD / same-day KEV catalogings (dateAdded <= published)
            kev_add_d = kev_date_by_cve.get(cid)
            if kev_add_d is not None and kev_add_d <= pub_d:
                if kev_add_d < pub_d:
                    excluded_pre_nvd_kev_count += 1
                else:
                    excluded_same_day_kev_count += 1
                continue

            # Finding 1D: Strip embedded CVSS temporal/exploit-maturity metrics (/E:*, /RL:*, /RC:*)
            clean_vec, was_stripped = strip_cvss_exploit_maturity(raw_vec)
            if was_stripped:
                vectors_with_exploit_maturity_stripped += 1

            records.append((cid, pub_d, clean_vec, cwes, kev_add_d))

    if reproduce:
        _verify_against_manifest(
            source_files,
            manifest_path=manifest_path if manifest_path is not None else MANIFEST_PATH,
        )

    excluded_pre_or_same_day_kev_count = excluded_pre_nvd_kev_count + excluded_same_day_kev_count

    t0 = time.perf_counter()
    eval_cids: List[str] = []
    eval_pub_dates: List[date] = []
    eval_kev_dates: List[Optional[date]] = []
    y_true: List[int] = []
    full_pipeline_scores: List[Tuple[int, int, int, float, int, float]] = []
    carver_scores: List[int] = []
    delta_t_neg_scores: List[float] = []
    cvss_scores: List[float] = []
    ssvc_urgent_structural = 0
    errors = 0

    with tempfile.TemporaryDirectory() as tmp:
        repo_paths = _build_fixture_repos(Path(tmp))
        pre_tel = collect_repo_telemetry(repo_paths["MT4_CI_SERVICE"], offline=True, use_cache=False)
        for cid, pub_d, clean_vec, cwes, kev_add_d in records:
            try:
                res = assess_vulnerability(
                    repo_target=repo_paths["MT4_CI_SERVICE"],
                    cwe=cwes if cwes else None,
                    cvss=clean_vec,
                    exposure="internet",
                    mission_tier="prod",
                    data_sensitivity="standard",
                    in_kev=False,
                    has_poc=False,
                    epss=None,
                    offline=True,
                    use_cache=False,
                    precollected_repo=pre_tel,
                )
            except Exception:
                errors += 1
                continue
            is_post_pub_kev = 1 if (kev_add_d is not None and kev_add_d > pub_d) else 0
            eval_cids.append(cid)
            eval_pub_dates.append(pub_d)
            eval_kev_dates.append(kev_add_d)
            y_true.append(is_post_pub_kev)
            cvss_scores.append(float(res.cvss.base_score))
            # Claude P2-3: Raw integer CARVER-V cleanly without hidden +1/tau_a tie-breaking
            carver_scores.append(int(res.carver_v.raw_total))
            delta_t_neg_scores.append(-(float(res.carver_v.ooda.delta_t_minutes) if res.carver_v.ooda else 0.0))
            # ChatGPT Finding 6: Exact production batch.py ranking tuple
            full_pipeline_scores.append(full_pipeline_rank_key(res))
            if res.carver_v.ssvc_decision in ("ACT", "ATTEND"):
                ssvc_urgent_structural += 1

    elapsed = time.perf_counter() - t0
    n = len(y_true)

    score_columns: Dict[str, Sequence[Any]] = {
        "delta_t_full_pipeline_rank": full_pipeline_scores,
        "delta_t_structural_carver": carver_scores,
        "delta_t_structural_tempo": delta_t_neg_scores,
        "baseline_cvss_base": cvss_scores,
    }
    full_eval = _evaluate_rankers(y_true, score_columns, cvss_scores)

    # Finding 1C: Fixed right-censoring-free outcome horizons (30d, 90d, 180d)
    fixed_horizons: Dict[str, Any] = {}
    for h_days in horizons:
        mature_idx, y_h = build_fixed_horizon_labels(eval_pub_dates, eval_kev_dates, snapshot_date, h_days)
        h_scores = {
            name: [vals[i] for i in mature_idx]
            for name, vals in score_columns.items()
        }
        h_cvss = [cvss_scores[i] for i in mature_idx]
        h_eval = _evaluate_rankers(y_h, h_scores, h_cvss)
        maturity_cutoff = (snapshot_date - timedelta(days=h_days)).isoformat()
        fixed_horizons[f"{h_days}d"] = {
            "horizon_days": h_days,
            "maturity_cutoff_published_le": maturity_cutoff,
            "right_censoring_free": True,
            **h_eval,
        }

    # Finding 1G & ChatGPT Finding 4: Calibration-set overlap & strictly disjoint metrics
    # Never fabricate strictly_disjoint_cohort when corpora.json was not loaded!
    if corpora_loaded:
        overlap_cves = sorted(cid for cid in eval_cids if cid in calibration_cves)
        overlap_set = set(overlap_cves)
        overlap_post_pub_kev_count = sum(
            1 for cid, y in zip(eval_cids, y_true, strict=True) if cid in overlap_set and y
        )
        disjoint_idx = [i for i, cid in enumerate(eval_cids) if cid not in overlap_set]
        disjoint_y = [y_true[i] for i in disjoint_idx]
        disjoint_scores = {
            name: [vals[i] for i in disjoint_idx]
            for name, vals in score_columns.items()
        }
        disjoint_cvss = [cvss_scores[i] for i in disjoint_idx]
        disjoint_eval: Optional[Dict[str, Any]] = _evaluate_rankers(disjoint_y, disjoint_scores, disjoint_cvss)
        disjoint_omitted_reason: Optional[str] = None
    else:
        overlap_cves = []
        overlap_post_pub_kev_count = 0
        disjoint_eval = None
        disjoint_omitted_reason = (
            "Calibration corpus (corpora.json) was not loaded; calibration overlap could not be verified."
        )

    return {
        "benchmark_name": "delta_t_retrospective_time_cohort_structural_only",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cutoff_date": cutoff_date.isoformat(),
        "snapshot_date": snapshot_date.isoformat(),
        "years_requested": list(years_requested),
        "years_loaded": list(years_loaded),
        "years_missing": list(years_missing),
        "years_evaluated": list(years_loaded),
        "leakage_controls": {
            "evaluation_type": "retrospective_time_cohort_using_current_nvd_metadata",
            "day_0_immutable_nvd_snapshot": False,
            "current_nvd_revision_disclosure": (
                "NVD 2.0 feeds represent a point-in-time snapshot (not day-0 publication snapshots); "
                "CVSS vectors and CWE assignments may reflect post-disclosure analyst revisions."
            ),
            "feed_partition_disclosure": (
                "Yearly NVD 2.0 feeds (nvdcve-2.0-YYYY.json.gz) are partitioned by CVE-ID year; "
                "the evaluated cohort covers CVE IDs from years_loaded (out of years_requested) "
                "published within [cutoff_date, snapshot_date]."
            ),
            "in_kev_supplied_to_scorer": False,
            "has_poc_supplied_to_scorer": False,
            "epss_supplied_to_scorer": False,
            "cvss_exploit_maturity_stripped": True,
            "vectors_with_exploit_maturity_stripped": vectors_with_exploit_maturity_stripped,
            "strict_post_publication_kev_only": True,
            "excluded_pre_or_same_day_kev_count": excluded_pre_or_same_day_kev_count,
            "excluded_post_snapshot_cve_count": excluded_post_snapshot_cve_count,
            "tie_handling": (
                "Exact analytical expected Top-k and expected Average Precision (PR-AUC) over uniform "
                "random tie-breaking within score tie groups (permutation-invariant). Raw integer "
                "CARVER-V is evaluated without hidden +1/tau_a tie-breaking."
            ),
            "full_pipeline_rank_key": (
                "(SSVC_RANK DESC, pre_exploit_tempo_deficit DESC, OODA_RANK DESC, "
                "delta_t_minutes ASC, carver_raw DESC, cvss_base DESC) — exact delta_t.batch production sort key."
            ),
            "cwe_priors_provenance": "Hand-authored 207-CWE domain priors (not statistically fitted to NVD/KEV corpus).",
            "calibration_disclosure": (
                "Zero/low-CIA clamp rules (R/V/E-CVSS-ZERO/LOW) were calibrated on the 280-case split "
                "(seed=20261225); strictly disjoint metrics excluding overlapping calibration CVEs are reported below."
            ),
            "brier_score_omitted_reason": "CARVER-V, Δt, and CVSS are ordinal/ranking scores, not calibrated probabilities.",
        },
        "harness": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "workload": "Single-process offline assess_vulnerability() with precollected MT4_CI_SERVICE RepoTelemetry",
            "evaluated_cves": n,
            "errors": errors,
            "elapsed_seconds": round(elapsed, 2),
            "assessments_per_sec_single_core": round(n / max(elapsed, 1e-6), 1),
        },
        "population": {
            "total_cves_published_ge_cutoff_with_cvss": total_with_cvss_ge_cutoff,
            "excluded_post_snapshot_cve_count": excluded_post_snapshot_cve_count,
            "excluded_pre_or_same_day_kev_count": excluded_pre_or_same_day_kev_count,
            "excluded_pre_nvd_kev_count": excluded_pre_nvd_kev_count,
            "excluded_same_day_kev_count": excluded_same_day_kev_count,
            "vectors_with_exploit_maturity_stripped": vectors_with_exploit_maturity_stripped,
            "cves_evaluated_post_publication_cohort": n,
            "subsequent_cisa_kevs": full_eval["population"]["strictly_post_publication_kevs"],
            "base_rate_pct": full_eval["population"]["base_rate_pct"],
            "structural_ssvc_act_or_attend_without_intel": ssvc_urgent_structural,
            "cvss_ge_9_count": full_eval["population"]["cvss_ge_9_count"],
            "cvss_ge_9_kev_hits": full_eval["population"]["cvss_ge_9_kev_hits"],
        },
        "ranking_pr_auc": full_eval["ranking_pr_auc"],
        "equal_alert_volume_comparison": full_eval["equal_alert_volume_comparison"],
        "fixed_horizons": fixed_horizons,
        "calibration_overlap": {
            "corpora_loaded": corpora_loaded,
            "calibration_total_rows": calibration_total_rows,
            "calibration_unique_cves": len(calibration_cves),
            "calibration_overlap_count": len(overlap_cves) if corpora_loaded else None,
            "calibration_overlap_post_pub_kev_count": overlap_post_pub_kev_count if corpora_loaded else None,
            "calibration_overlap_cves": overlap_cves[:25] if corpora_loaded else [],
            "strictly_disjoint_cohort": disjoint_eval,
            "strictly_disjoint_omitted_reason": disjoint_omitted_reason,
        },
        "source_files": source_files,
    }


def _parse_years_arg(raw: Optional[str]) -> Optional[Tuple[int, ...]]:
    if not raw:
        return None
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    if not parts:
        return None
    return tuple(sorted({int(p) for p in parts}))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cutoff", default="2024-01-01", help="Cohort start date YYYY-MM-DD (default: 2024-01-01).")
    ap.add_argument("--years", default=None, help="Optional comma-separated NVD feed years (default: cutoff year..snapshot year).")
    ap.add_argument("--corpora", default=None, help="Optional path to corpora.json for calibration overlap exclusion.")
    ap.add_argument("--reproduce", action="store_true", help="Verify local feed SHA-256 hashes match benchmarks/results/corpus_manifest.json.")
    ap.add_argument(
        "--allow-missing-feeds",
        action="store_true",
        help="Exploratory opt-in (forbidden with --reproduce): proceed when requested yearly NVD feeds are missing and record them in years_missing.",
    )
    ap.add_argument("--out", default=str(RESULTS_DIR / "temporal_split_2024.json"))
    args = ap.parse_args()

    if args.reproduce and args.allow_missing_feeds:
        ap.error("--allow-missing-feeds cannot be combined with --reproduce.")

    res = run_temporal_split(
        cutoff=args.cutoff,
        years=_parse_years_arg(args.years),
        corpora_path=Path(args.corpora) if args.corpora else None,
        reproduce=args.reproduce,
        allow_missing_feeds=args.allow_missing_feeds,
    )
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    disjoint_block = res["calibration_overlap"]["strictly_disjoint_cohort"]
    print(json.dumps({
        "benchmark_name": res["benchmark_name"],
        "cutoff_date": res["cutoff_date"],
        "snapshot_date": res["snapshot_date"],
        "years_requested": res["years_requested"],
        "years_loaded": res["years_loaded"],
        "years_missing": res["years_missing"],
        "years_evaluated": res["years_evaluated"],
        "evaluated_cves": res["harness"]["evaluated_cves"],
        "excluded_pre_or_same_day_kev_count": res["population"]["excluded_pre_or_same_day_kev_count"],
        "subsequent_cisa_kevs": res["population"]["subsequent_cisa_kevs"],
        "vectors_with_exploit_maturity_stripped": res["population"]["vectors_with_exploit_maturity_stripped"],
        "structural_ssvc_act_or_attend_without_intel": res["population"]["structural_ssvc_act_or_attend_without_intel"],
        "assessments_per_sec_single_core": res["harness"]["assessments_per_sec_single_core"],
        "ranking_pr_auc": res["ranking_pr_auc"],
        "calibration_overlap_count": res["calibration_overlap"]["calibration_overlap_count"],
        "disjoint_ranking_pr_auc": disjoint_block["ranking_pr_auc"] if disjoint_block is not None else None,
        "strictly_disjoint_omitted_reason": res["calibration_overlap"]["strictly_disjoint_omitted_reason"],
        "fixed_horizon_pr_auc": {
            k: {
                "n": v["population"]["evaluated_cves"],
                "kev": v["population"]["strictly_post_publication_kevs"],
                "pr_auc": v["ranking_pr_auc"],
            }
            for k, v in res["fixed_horizons"].items()
        },
    }, indent=2))


if __name__ == "__main__":
    main()
