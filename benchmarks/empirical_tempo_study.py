#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Empirical Tempo Calibration Feasibility Study (Phase 3 / v0.4.0).

Analyzes NVD 2.0 publication timestamps (`published`) vs. CISA KEV catalog inclusion dates
(`dateAdded`) across the locally cached NVD + KEV corpus (`~/.cache/delta-t/census_feeds/`).

CRITICAL SCIENTIFIC CAVEATS:
  1. CISA KEV `dateAdded` is a *delayed public cataloging signal*, NOT the true timestamp of
     first observed wild exploitation (nor public PoC release).
  2. Current NVD 2.0 feeds represent point-in-time metadata (not immutable day-0 publication
     snapshots) and may include post-disclosure CVSS/CWE analyst revisions.
  3. Strict disclosure-time correlation track (Finding 1E):
       * Uses ONLY NVD-supplied CWE (`nd["cwe"] or "CWE-UNKNOWN"`), NEVER falling back to
         `kv["cwes"]` from the outcome CISA KEV catalog.
       * Strips embedded CVSS temporal / exploit-maturity metrics (`/E:*`, `/RL:*`, `/RC:*`)
         via `strip_cvss_exploit_maturity()` before calling `assess_vulnerability()`.
       * Forces `in_kev=False`, `has_poc=False`, `epss=None` (zero threat-intel leakage).
     The KEV-CWE-enriched family breakdown is reported separately and explicitly labeled as
     retrospective descriptive metadata only.
  4. Source-file SHA-256 provenance (Finding 1F):
       * Records exact SHA-256 digests and byte sizes for `cisa_kev.json`, `nvd_has_kev.json`,
         and every yearly `nvdcve-2.0-*.json.gz` file read into `source_files`.

Usage:
  PYTHONPATH=src python3 benchmarks/empirical_tempo_study.py
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import date, datetime, timezone
import gzip
import hashlib
import json
import math
from pathlib import Path
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from delta_t import assess_vulnerability  # noqa: E402
from delta_t.cwe import get_cwe_profile  # noqa: E402
from run_temporal_split import strip_cvss_exploit_maturity  # noqa: E402

FEEDS_DIR = Path.home() / ".cache" / "delta-t" / "census_feeds"
OUT_PATH = REPO_ROOT / "benchmarks" / "results" / "empirical_tempo_study.json"
MANIFEST_PATH = REPO_ROOT / "benchmarks" / "results" / "corpus_manifest.json"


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
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry, strict=True))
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
            val = str(d.get("value") or "").strip().upper()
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


def _file_provenance(path: Path, raw_bytes: Optional[bytes] = None) -> Dict[str, Any]:
    blob = raw_bytes if raw_bytes is not None else path.read_bytes()
    return {
        "sha256": hashlib.sha256(blob).hexdigest(),
        "size_bytes": len(blob),
    }


def _load_nvd_for_cves(
    target_cves: Set[str],
    feeds_dir: Path = FEEDS_DIR,
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    found: Dict[str, Dict[str, Any]] = {}
    read_files: Dict[str, Dict[str, Any]] = {}

    # 1. Fast path: nvd_has_kev.json if present
    kev_nvd = feeds_dir / "nvd_has_kev.json"
    if kev_nvd.is_file():
        raw_bytes = kev_nvd.read_bytes()
        read_files[kev_nvd.name] = _file_provenance(kev_nvd, raw_bytes)
        data = json.loads(raw_bytes.decode("utf-8"))
        for item in data.get("vulnerabilities") or []:
            cve = item.get("cve") or {}
            cid = str(cve.get("id") or "").upper()
            if cid in target_cves:
                found[cid] = _extract_nvd_fields(cve)

    # 2. Backfill any missing KEV CVEs from yearly NVD 2.0 feeds
    missing = target_cves - set(found.keys())
    if missing:
        for gz_path in sorted(feeds_dir.glob("nvdcve-2.0-*.json.gz")):
            if not missing:
                break
            raw_gz = gz_path.read_bytes()
            read_files[gz_path.name] = _file_provenance(gz_path, raw_gz)
            with gzip.open(gz_path, "rt", encoding="utf-8") as fh:
                blob = json.load(fh)
            for item in blob.get("vulnerabilities") or []:
                cve = item.get("cve") or {}
                cid = str(cve.get("id") or "").upper()
                if cid in missing:
                    found[cid] = _extract_nvd_fields(cve)
                    missing.discard(cid)
    return found, read_files


def build_study_record(
    cid: str,
    nd: Dict[str, Any],
    kv: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    """Build a study record strictly separating disclosure-time NVD inputs from KEV outcome metadata.

    Finding 1E:
      - `cwe_disclosure` uses ONLY `nd["cwe"] or "CWE-UNKNOWN"` (NEVER `kv["cwes"]`).
      - `cvss_vector_structural` strips embedded `/E:*`, `/RL:*`, `/RC:*` metrics.
      - `cwe_retrospective_kev_enriched` preserves the KEV-CWE-enriched label strictly for
        separate retrospective descriptive tables.
    """
    pub_d = _parse_iso_date(str(nd.get("published") or ""))
    add_d = _parse_iso_date(str(kv.get("dateAdded") or ""))
    if not pub_d or not add_d:
        return None
    lag_days = (add_d - pub_d).days

    nvd_cwe = nd.get("cwe")
    disclosure_cwe = str(nvd_cwe).strip().upper() if nvd_cwe else "CWE-UNKNOWN"
    disclosure_prof = get_cwe_profile(disclosure_cwe)

    kev_cwes = kv.get("cwes") or []
    kev_fallback_cwe = str(kev_cwes[0]).strip().upper() if kev_cwes else None
    retrospective_cwe = disclosure_cwe if nvd_cwe else (kev_fallback_cwe or "CWE-UNKNOWN")
    retrospective_prof = get_cwe_profile(retrospective_cwe)
    used_kev_cwe_fallback_retro = (not nvd_cwe) and bool(kev_fallback_cwe)

    ransom = str(kv.get("knownRansomwareCampaignUse") or "").strip().lower() == "known"
    raw_vec = nd.get("cvss_vector")
    clean_vec, stripped_e = strip_cvss_exploit_maturity(raw_vec) if raw_vec else (None, False)

    av = None
    if clean_vec:
        for tok in clean_vec.split("/"):
            if tok.startswith("AV:"):
                av = tok.split(":", 1)[1]
                break

    return {
        "cve_id": cid,
        "nvd_published": pub_d.isoformat(),
        "kev_date_added": add_d.isoformat(),
        "lag_days": lag_days,
        "cwe_disclosure": disclosure_cwe,
        "cwe_family_disclosure": disclosure_prof.family,
        "cwe_retrospective_kev_enriched": retrospective_cwe,
        "cwe_family_retrospective_kev_enriched": retrospective_prof.family,
        "kev_cwe_fallback_avoided": used_kev_cwe_fallback_retro,
        "cvss_vector_raw": raw_vec,
        "cvss_vector_structural": clean_vec,
        "cvss_exploit_maturity_stripped": stripped_e,
        "cvss_av": av or "UNKNOWN",
        "ransomware": ransom,
        "has_nvd_exploit_ref": bool(nd.get("has_exploit_ref")),
    }


def evaluate_disclosure_time_correlation(records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Score records strictly with NVD-only CWE (`CWE-UNKNOWN` if absent), stripped CVSS `E:*`, and zero intel."""
    modeled_tau_a: List[float] = []
    modeled_t_a: List[float] = []
    obs_lags_for_corr: List[float] = []
    obs_pos_lags: List[float] = []
    tau_a_for_pos: List[float] = []
    bucket_lags: Dict[str, List[int]] = defaultdict(list)
    missing_nvd_cwe_count = 0
    kev_cwe_fallback_avoided_count = 0
    vectors_with_exploit_maturity_stripped = 0
    scored_cwes: List[str] = []

    with tempfile.TemporaryDirectory() as td:
        for r in records:
            vec = r.get("cvss_vector_structural")
            if not vec:
                continue
            cwe_in = r["cwe_disclosure"]
            if cwe_in == "CWE-UNKNOWN":
                missing_nvd_cwe_count += 1
            if r.get("kev_cwe_fallback_avoided"):
                kev_cwe_fallback_avoided_count += 1
            if r.get("cvss_exploit_maturity_stripped"):
                vectors_with_exploit_maturity_stripped += 1

            res = assess_vulnerability(
                repo_target=td,
                cwe=cwe_in,
                cvss=vec,
                exposure="internet",
                mission_tier="prod",
                in_kev=False,
                has_poc=False,
                epss=None,
                offline=True,
                use_cache=False,
            )
            assert res.carver_v.ooda is not None
            scored_cwes.append(res.cwe.cwe_id)
            tau_a = float(res.carver_v.ooda.tau_a_minutes)
            t_a = float(res.carver_v.ooda.adversary_tempo_index)
            modeled_tau_a.append(tau_a)
            modeled_t_a.append(t_a)
            obs_lags_for_corr.append(float(r["lag_days"]))
            bucket_lags[f"{int(round(tau_a))}m"].append(int(r["lag_days"]))
            if r["lag_days"] > 0:
                obs_pos_lags.append(float(r["lag_days"]))
                tau_a_for_pos.append(tau_a)

    rho_all = _spearman(modeled_tau_a, obs_lags_for_corr)
    rho_pos = _spearman(tau_a_for_pos, obs_pos_lags)
    ladder_bucket_summary = {
        k: _summarize_lags(v)
        for k, v in sorted(bucket_lags.items(), key=lambda kv: int(kv[0][:-1]))
        if len(v) >= 5
    }

    return {
        "strict_disclosure_track_controls": {
            "nvd_cwe_only_no_kev_fallback": True,
            "cvss_exploit_maturity_stripped": True,
            "in_kev_supplied": False,
            "has_poc_supplied": False,
            "epss_supplied": False,
        },
        "evaluated_modern_kev_with_cvss": len(modeled_tau_a),
        "missing_nvd_cwe_scored_as_unknown_count": missing_nvd_cwe_count,
        "kev_cwe_fallback_avoided_count": kev_cwe_fallback_avoided_count,
        "vectors_with_exploit_maturity_stripped": vectors_with_exploit_maturity_stripped,
        "spearman_tau_a_vs_lag_all_modern": rho_all,
        "spearman_tau_a_vs_lag_positive_only": rho_pos,
        "observed_lag_by_modeled_tau_a_bucket": ladder_bucket_summary,
        "_scored_cwe_ids": scored_cwes,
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
    for fname, meta in source_files.items():
        exp_sha = str((expected_feeds.get(fname) or {}).get("sha256") or "").strip()
        actual_sha = str(meta.get("sha256") or "").strip()
        if not exp_sha:
            raise ValueError(
                f"Unrecorded source file for --reproduce: {fname!r} has no SHA-256 entry in {manifest_path}"
            )
        if not actual_sha or actual_sha != exp_sha:
            raise RuntimeError(
                f"Feed drift detected for --reproduce on {fname}: actual sha256={actual_sha!r} != manifest sha256={exp_sha!r}"
            )


def run_study(
    feeds_dir: Optional[Path] = None,
    out_path: Optional[Path] = OUT_PATH,
    write_output: bool = True,
    reproduce: bool = False,
    manifest_path: Optional[Path] = None,
) -> Dict[str, Any]:
    fdir = Path(feeds_dir) if feeds_dir is not None else FEEDS_DIR
    kev_path = fdir / "cisa_kev.json"
    if not kev_path.is_file():
        raise FileNotFoundError(f"Missing cached CISA KEV catalog at {kev_path}")
    kev_bytes = kev_path.read_bytes()
    kev_raw = json.loads(kev_bytes.decode("utf-8"))
    vulns = kev_raw.get("vulnerabilities") or []

    source_files: Dict[str, Dict[str, Any]] = {
        "cisa_kev.json": {
            **_file_provenance(kev_path, kev_bytes),
            "catalog_version": kev_raw.get("catalogVersion"),
            "date_released": kev_raw.get("dateReleased"),
        }
    }

    kev_map: Dict[str, Dict[str, Any]] = {}
    for v in vulns:
        cid = str(v.get("cveID") or "").upper()
        if cid:
            kev_map[cid] = v

    nvd_map, nvd_read_files = _load_nvd_for_cves(set(kev_map.keys()), feeds_dir=fdir)
    source_files.update(nvd_read_files)

    if reproduce:
        _verify_against_manifest(
            source_files,
            manifest_path=manifest_path if manifest_path is not None else MANIFEST_PATH,
        )

    records: List[Dict[str, Any]] = []
    for cid, kv in sorted(kev_map.items()):
        nd = nvd_map.get(cid)
        if not nd:
            continue
        rec = build_study_record(cid, nd, kv)
        if rec is not None:
            records.append(rec)

    all_lags = [r["lag_days"] for r in records]
    modern = [r for r in records if r["nvd_published"] >= "2022-01-01"]
    modern_lags = [r["lag_days"] for r in modern]
    modern_ransom = [r["lag_days"] for r in modern if r["ransomware"]]
    modern_non_ransom = [r["lag_days"] for r in modern if not r["ransomware"]]

    by_family_nvd_raw: Dict[str, List[int]] = defaultdict(list)
    by_family_retro_raw: Dict[str, List[int]] = defaultdict(list)
    by_av_raw: Dict[str, List[int]] = defaultdict(list)
    for r in modern:
        by_family_nvd_raw[r["cwe_family_disclosure"]].append(r["lag_days"])
        by_family_retro_raw[r["cwe_family_retrospective_kev_enriched"]].append(r["lag_days"])
        by_av_raw[r["cvss_av"]].append(r["lag_days"])

    by_family_nvd = {
        fam: _summarize_lags(vals)
        for fam, vals in sorted(by_family_nvd_raw.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        if len(vals) >= 5
    }
    by_family_retro = {
        fam: _summarize_lags(vals)
        for fam, vals in sorted(by_family_retro_raw.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        if len(vals) >= 5
    }
    by_av = {
        av: _summarize_lags(vals)
        for av, vals in sorted(by_av_raw.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    }

    corr_result = evaluate_disclosure_time_correlation(modern)
    corr_public = {k: v for k, v in corr_result.items() if not k.startswith("_")}

    report: Dict[str, Any] = {
        "study": "delta-t Empirical Tempo Calibration Feasibility Spike (v0.4.0)",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "data_sources": {
            "cisa_kev_catalog_version": kev_raw.get("catalogVersion"),
            "cisa_kev_date_released": kev_raw.get("dateReleased"),
            "cisa_kev_total_entries": len(kev_map),
            "nvd_matched_entries": len(records),
            "modern_cohort_cutoff": "nvd_published >= 2022-01-01",
            "modern_cohort_count": len(modern),
        },
        "methodological_caveats": [
            "CISA KEV dateAdded is a delayed public cataloging date, NOT the date of first observed wild exploitation or public PoC publication.",
            "Current NVD 2.0 feeds represent point-in-time metadata (not immutable day-0 publication snapshots) and may reflect post-disclosure CVSS/CWE revisions.",
            "Pre-2022 CVEs exhibit multi-year artificial lag because CISA KEV launched in November 2021 and backfilled historical vulnerabilities; all substantive calibration analysis therefore uses the post-launch modern cohort (nvd_published >= 2022-01-01).",
            "Strict disclosure-time delta-t correlation omits KEV, EPSS, and PoC inputs, strips embedded CVSS temporal/exploit-maturity metrics (/E:*, /RL:*, /RC:*), and uses NVD-only CWEs (falling back to CWE-UNKNOWN, NEVER to CISA KEV catalog CWEs).",
            "The KEV-CWE-enriched family breakdown is isolated in a separate retrospective metadata section and is NOT used in disclosure-time scoring.",
        ],
        "full_kev_catalog_lag": _summarize_lags(all_lags),
        "modern_cohort_2022_plus_lag": _summarize_lags(modern_lags),
        "modern_cohort_by_ransomware": {
            "ransomware_known": _summarize_lags(modern_ransom),
            "ransomware_unknown": _summarize_lags(modern_non_ransom),
        },
        "modern_cohort_by_cvss_av": by_av,
        "modern_cohort_by_cwe_family_nvd_only": by_family_nvd,
        "modern_cohort_by_cwe_family_retrospective_kev_enriched": {
            "metadata_warning": (
                "Retrospective descriptive breakdown ONLY: fills missing NVD CWEs with outcome CISA KEV "
                "catalog CWEs. Excluded from disclosure_time_tau_a_correlation to prevent target-metadata leakage."
            ),
            "kev_cwe_fallback_entries_in_modern_cohort": sum(1 for r in modern if r["kev_cwe_fallback_avoided"]),
            "families": by_family_retro,
        },
        "disclosure_time_tau_a_correlation": corr_public,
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
        "source_files": source_files,
    }
    if write_output and out_path is not None:
        out_p = Path(out_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reproduce", action="store_true", help="Verify local feed SHA-256 hashes match benchmarks/results/corpus_manifest.json.")
    ap.add_argument("--out", default=str(OUT_PATH), help="Output JSON path.")
    args = ap.parse_args()

    rep = run_study(out_path=Path(args.out), write_output=True, reproduce=args.reproduce)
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
            "missing_nvd_cwe_unknown": rep["disclosure_time_tau_a_correlation"]["missing_nvd_cwe_scored_as_unknown_count"],
            "kev_cwe_fallback_avoided": rep["disclosure_time_tau_a_correlation"]["kev_cwe_fallback_avoided_count"],
            "vectors_with_exploit_maturity_stripped": rep["disclosure_time_tau_a_correlation"]["vectors_with_exploit_maturity_stripped"],
            "spearman_all": rep["disclosure_time_tau_a_correlation"]["spearman_tau_a_vs_lag_all_modern"],
            "spearman_pos": rep["disclosure_time_tau_a_correlation"]["spearman_tau_a_vs_lag_positive_only"],
        },
        "source_files": list(rep["source_files"].keys()),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
