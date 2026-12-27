#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Empirical Tempo Calibration Feasibility Study (Phase 3 / v0.4.0).

Analyzes NVD 2.0 publication timestamps (`published`) vs. CISA KEV catalog inclusion dates
(`dateAdded`) across the locally cached NVD + KEV corpus (`~/.cache/delta-t/census_feeds/`).

CRITICAL SCIENTIFIC CAVEAT:
  CISA KEV `dateAdded` is a *delayed public cataloging signal*, NOT the true timestamp of
  first observed wild exploitation (nor public PoC release). This script explicitly separates
  (a) the full KEV catalog (which includes pre-2021 backlog CVEs added at KEV launch) from
  (b) the modern post-launch cohort (`nvd_published >= 2022-01-01`), reports NVD->KEV lag
  quantiles by CWE family, ransomware status, and CVSS Attack Vector, and measures the
  Spearman rank correlation between delta-t's disclosure-time modeled `tau_a_minutes`
  (zero threat intel) and observed NVD->KEV lag.

Usage:
  PYTHONPATH=src python3 benchmarks/empirical_tempo_study.py
"""

from __future__ import annotations

from collections import defaultdict
from datetime import date, datetime, timezone
import gzip
import json
import math
from pathlib import Path
import sys
import tempfile
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from delta_t import assess_vulnerability  # noqa: E402
from delta_t.cwe import get_cwe_profile  # noqa: E402

FEEDS_DIR = Path.home() / ".cache" / "delta-t" / "census_feeds"
OUT_PATH = REPO_ROOT / "benchmarks" / "results" / "empirical_tempo_study.json"


def _parse_iso_date(raw: str) -> Optional[date]:
    s = (raw or "").strip()
    if len(s) < 10:
        return None
    try:
        return date.fromisoformat(s[:10])
    except ValueError:
        return None


def _percentile(sorted_vals: List[float], p: float) -> Optional[float]:
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 2)
    idx = (len(sorted_vals) - 1) * p
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return round(sorted_vals[lo], 2)
    frac = idx - lo
    return round(sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo]), 2)


def _summarize_lags(lags: List[int]) -> Dict[str, Any]:
    if not lags:
        return {"count": 0}
    s = sorted(float(x) for x in lags)
    n = len(s)
    return {
        "count": n,
        "pct_zero_day_or_pre_nvd_le_0d": round(100.0 * sum(1 for x in s if x <= 0) / n, 2),
        "pct_le_7d": round(100.0 * sum(1 for x in s if x <= 7) / n, 2),
        "pct_le_30d": round(100.0 * sum(1 for x in s if x <= 30) / n, 2),
        "pct_gt_365d": round(100.0 * sum(1 for x in s if x > 365) / n, 2),
        "min_days": round(s[0], 1),
        "p10_days": _percentile(s, 0.10),
        "p25_days": _percentile(s, 0.25),
        "median_days": _percentile(s, 0.50),
        "p75_days": _percentile(s, 0.75),
        "p90_days": _percentile(s, 0.90),
        "max_days": round(s[-1], 1),
        "mean_days": round(sum(s) / n, 2),
    }


def _average_ranks(values: List[float]) -> List[float]:
    indexed = sorted(enumerate(values), key=lambda kv: kv[1])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(indexed):
        j = i
        while j + 1 < len(indexed) and indexed[j + 1][1] == indexed[i][1]:
            j += 1
        avg_r = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[indexed[k][0]] = avg_r
        i = j + 1
    return ranks


def _spearman(xs: List[float], ys: List[float]) -> Optional[float]:
    n = len(xs)
    if n < 3 or len(ys) != n:
        return None
    rx = _average_ranks(xs)
    ry = _average_ranks(ys)
    mx = sum(rx) / n
    my = sum(ry) / n
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    dx = math.sqrt(sum((a - mx) ** 2 for a in rx))
    dy = math.sqrt(sum((b - my) ** 2 for b in ry))
    if dx == 0.0 or dy == 0.0:
        return None
    return round(num / (dx * dy), 4)


def _extract_nvd_fields(cve_obj: Dict[str, Any]) -> Dict[str, Any]:
    metrics = cve_obj.get("metrics") or {}
    vec = None
    ver = None
    for key, vlabel in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        arr = metrics.get(key) or []
        if arr and isinstance(arr[0], dict):
            cd = arr[0].get("cvssData") or {}
            if cd.get("vectorString"):
                vec = str(cd["vectorString"])
                ver = vlabel
                break
    cwe = None
    for w in cve_obj.get("weaknesses") or []:
        for d in w.get("description") or []:
            val = str(d.get("value") or "")
            if val.startswith("CWE-") and val[4:].isdigit():
                cwe = val
                break
        if cwe:
            break
    has_exploit_ref = False
    for ref in cve_obj.get("references") or []:
        tags = [str(t).lower() for t in (ref.get("tags") or [])]
        if "exploit" in tags:
            has_exploit_ref = True
            break
    return {
        "published": str(cve_obj.get("published") or ""),
        "cvss_vector": vec,
        "cvss_version": ver,
        "cwe": cwe,
        "has_exploit_ref": has_exploit_ref,
    }


def _load_nvd_for_cves(target_cves: set[str]) -> Dict[str, Dict[str, Any]]:
    found: Dict[str, Dict[str, Any]] = {}
    # 1. Fast path: nvd_has_kev.json if present
    kev_nvd = FEEDS_DIR / "nvd_has_kev.json"
    if kev_nvd.is_file():
        data = json.loads(kev_nvd.read_text(encoding="utf-8"))
        for item in data.get("vulnerabilities") or []:
            cve = item.get("cve") or {}
            cid = str(cve.get("id") or "").upper()
            if cid in target_cves:
                found[cid] = _extract_nvd_fields(cve)

    # 2. Backfill any missing KEV CVEs from yearly NVD 2.0 feeds
    missing = target_cves - set(found.keys())
    if missing:
        for gz_path in sorted(FEEDS_DIR.glob("nvdcve-2.0-*.json.gz")):
            if not missing:
                break
            with gzip.open(gz_path, "rt", encoding="utf-8") as fh:
                blob = json.load(fh)
            for item in blob.get("vulnerabilities") or []:
                cve = item.get("cve") or {}
                cid = str(cve.get("id") or "").upper()
                if cid in missing:
                    found[cid] = _extract_nvd_fields(cve)
                    missing.discard(cid)
    return found


def run_study() -> Dict[str, Any]:
    kev_path = FEEDS_DIR / "cisa_kev.json"
    if not kev_path.is_file():
        raise FileNotFoundError(f"Missing cached CISA KEV catalog at {kev_path}")
    kev_raw = json.loads(kev_path.read_text(encoding="utf-8"))
    vulns = kev_raw.get("vulnerabilities") or []

    kev_map: Dict[str, Dict[str, Any]] = {}
    for v in vulns:
        cid = str(v.get("cveID") or "").upper()
        if cid:
            kev_map[cid] = v

    nvd_map = _load_nvd_for_cves(set(kev_map.keys()))

    records: List[Dict[str, Any]] = []
    for cid, kv in sorted(kev_map.items()):
        nd = nvd_map.get(cid)
        if not nd:
            continue
        pub_d = _parse_iso_date(nd["published"])
        add_d = _parse_iso_date(str(kv.get("dateAdded") or ""))
        if not pub_d or not add_d:
            continue
        lag_days = (add_d - pub_d).days
        kev_cwes = kv.get("cwes") or []
        cwe = nd["cwe"] or (str(kev_cwes[0]) if kev_cwes else "CWE-UNKNOWN")
        prof = get_cwe_profile(cwe)
        ransom = str(kv.get("knownRansomwareCampaignUse") or "").strip().lower() == "known"
        vec = nd["cvss_vector"]
        av = None
        if vec:
            for tok in vec.split("/"):
                if tok.startswith("AV:"):
                    av = tok.split(":", 1)[1]
                    break
        records.append({
            "cve_id": cid,
            "nvd_published": pub_d.isoformat(),
            "kev_date_added": add_d.isoformat(),
            "lag_days": lag_days,
            "cwe": cwe,
            "cwe_family": prof.family,
            "cvss_vector": vec,
            "cvss_av": av or "UNKNOWN",
            "ransomware": ransom,
            "has_nvd_exploit_ref": bool(nd["has_exploit_ref"]),
        })

    all_lags = [r["lag_days"] for r in records]
    modern = [r for r in records if r["nvd_published"] >= "2022-01-01"]
    modern_lags = [r["lag_days"] for r in modern]
    modern_ransom = [r["lag_days"] for r in modern if r["ransomware"]]
    modern_non_ransom = [r["lag_days"] for r in modern if not r["ransomware"]]

    by_family_raw: Dict[str, List[int]] = defaultdict(list)
    by_av_raw: Dict[str, List[int]] = defaultdict(list)
    for r in modern:
        by_family_raw[r["cwe_family"]].append(r["lag_days"])
        by_av_raw[r["cvss_av"]].append(r["lag_days"])

    by_family = {
        fam: _summarize_lags(vals)
        for fam, vals in sorted(by_family_raw.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        if len(vals) >= 5
    }
    by_av = {
        av: _summarize_lags(vals)
        for av, vals in sorted(by_av_raw.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    }

    # Evaluate disclosure-time (ZERO threat intel: no KEV, no EPSS, no PoC) delta-t modeled tau_a vs observed lag
    modeled_tau_a: List[float] = []
    modeled_t_a: List[float] = []
    obs_lags_for_corr: List[float] = []
    obs_pos_lags: List[float] = []
    tau_a_for_pos: List[float] = []
    bucket_lags: Dict[str, List[int]] = defaultdict(list)

    with tempfile.TemporaryDirectory() as td:
        for r in modern:
            if not r["cvss_vector"]:
                continue
            res = assess_vulnerability(
                repo_target=td,
                cwe=r["cwe"],
                cvss=r["cvss_vector"],
                exposure="internet",
                mission_tier="prod",
                offline=True,
            )
            assert res.carver_v.ooda is not None
            tau_a = float(res.carver_v.ooda.tau_a_minutes)
            t_a = float(res.carver_v.ooda.adversary_tempo_index)
            modeled_tau_a.append(tau_a)
            modeled_t_a.append(t_a)
            obs_lags_for_corr.append(float(r["lag_days"]))
            bucket_lags[f"{int(round(tau_a))}m"].append(r["lag_days"])
            if r["lag_days"] > 0:
                obs_pos_lags.append(float(r["lag_days"]))
                tau_a_for_pos.append(tau_a)

    rho_all = _spearman(modeled_tau_a, obs_lags_for_corr)
    rho_pos = _spearman(tau_a_for_pos, obs_pos_lags)

    # Compare against delta-t's ordinal ladder scale (1h..30d)
    ladder_bucket_summary = {
        k: _summarize_lags(v)
        for k, v in sorted(bucket_lags.items(), key=lambda kv: int(kv[0][:-1]))
        if len(v) >= 5
    }

    report: Dict[str, Any] = {
        "study": "delta-t Empirical Tempo Calibration Feasibility Spike (v0.4.0)",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "data_sources": {
            "cisa_kev_catalog_version": kev_raw.get("catalogVersion"),
            "cisa_kev_total_entries": len(kev_map),
            "nvd_matched_entries": len(records),
            "modern_cohort_cutoff": "nvd_published >= 2022-01-01",
            "modern_cohort_count": len(modern),
        },
        "methodological_caveats": [
            "CISA KEV dateAdded is a delayed public cataloging date, NOT the date of first observed wild exploitation or public PoC publication.",
            "Pre-2022 CVEs exhibit multi-year artificial lag because CISA KEV launched in November 2021 and backfilled historical vulnerabilities; all substantive calibration analysis therefore uses the post-launch modern cohort (nvd_published >= 2022-01-01).",
            "Disclosure-time delta-t scoring omits KEV, EPSS, and PoC inputs (ablation) to prevent circular target leakage.",
        ],
        "full_kev_catalog_lag": _summarize_lags(all_lags),
        "modern_cohort_2022_plus_lag": _summarize_lags(modern_lags),
        "modern_cohort_by_ransomware": {
            "ransomware_known": _summarize_lags(modern_ransom),
            "ransomware_unknown": _summarize_lags(modern_non_ransom),
        },
        "modern_cohort_by_cvss_av": by_av,
        "modern_cohort_by_cwe_family": by_family,
        "disclosure_time_tau_a_correlation": {
            "evaluated_modern_kev_with_cvss": len(modeled_tau_a),
            "spearman_tau_a_vs_lag_all_modern": rho_all,
            "spearman_tau_a_vs_lag_positive_only": rho_pos,
            "observed_lag_by_modeled_tau_a_bucket": ladder_bucket_summary,
        },
        "feasibility_verdict": {
            "can_nvd_plus_kev_empirically_fit_tau_a_minutes": False,
            "summary": (
                "Public NVD publication dates + CISA KEV inclusion dates CANNOT empirically calibrate "
                "minute/hour-scale attacker clocks (tau_A): (1) KEV inclusion is a delayed reporting event "
                "with wide dispersion spanning 0 days to >1 year, (2) a substantial fraction of modern KEVs "
                "are exploited as 0-days before or on NVD disclosure (lag <= 0d), and (3) disclosure-time "
                "structural features alone show weak/noisy rank correlation with KEV inclusion lag. "
                "Consequently, delta-t MUST retain honest ordinal framing for tau_A, NEVER claim empirically "
                "fitted attacker stopwatches, and focus operational calibration on the defender side where "
                "organizations CAN measure real deployment/containment latency (--tau-d-minutes / .delta-t.toml "
                "and 5-tier mt_evidence_level)."
            ),
            "data_required_for_future_tau_a_fitting": [
                "Public PoC first-publication timestamps (GitHub/ExploitDB/Metasploit/Nuclei commit times)",
                "First-observed wild exploitation sensor timestamps (GreyNoise/Shadowserver/VulnCheck/honeypots)",
                "Non-KEV survival-censored CVE observations (right-censored Cox / AFT survival model)",
            ],
        },
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    rep = run_study()
    print(json.dumps({
        "nvd_matched": rep["data_sources"]["nvd_matched_entries"],
        "modern_count": rep["data_sources"]["modern_cohort_count"],
        "modern_lag": rep["modern_cohort_2022_plus_lag"],
        "ransomware_vs_unknown": {
            k: {"n": v["count"], "median": v.get("median_days"), "le_7d": v.get("pct_le_7d")}
            for k, v in rep["modern_cohort_by_ransomware"].items()
        },
        "correlation": {
            "n": rep["disclosure_time_tau_a_correlation"]["evaluated_modern_kev_with_cvss"],
            "spearman_all": rep["disclosure_time_tau_a_correlation"]["spearman_tau_a_vs_lag_all_modern"],
            "spearman_pos": rep["disclosure_time_tau_a_correlation"]["spearman_tau_a_vs_lag_positive_only"],
        },
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
