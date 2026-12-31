#!/usr/bin/env python3
"""2017–2026 All-Modern-CVSS + Historical KEV + Exhaustive Bugcrowd VRT Full Census.

Streams and caches official bulk feeds into `~/.cache/delta-t/census_feeds/` (never bloating Git):
  1. NIST NVD v2.0 yearly bulk feeds (`2017` through `2026`, all 10 years)
  2. NIST NVD `hasKev` complete catalog (`1999–2026`, covering every pre-2017 historical KEV legend)
  3. FIRST.org EPSS complete daily feed (`epss_scores-current.csv.gz`, 434k+ CVEs)
  4. CISA Known Exploited Vulnerabilities (`known_exploited_vulnerabilities.json`, ransomware flags)
  5. OSV / GitHub Reviewed Advisory ecosystems (`PyPI`, `Go`, `crates.io`, `Maven`, `RubyGems`,
     `NuGet`, `Packagist`, `GitHub Actions`) for thousands of real-world CVSS v4.0 & dual v3.1/v4.0 vectors
  6. Bugcrowd Official Vulnerability Rating Taxonomy (100% exhaustive CWE-mapped leaves x 12 postures)

Evaluates every valid record through the full zero-dependency `delta_t.calculator.assess_vulnerability`
engine across all CPU cores (`multiprocessing`), auditing parser resilience, CWE coverage, KEV recall,
ransomware capture, high-CVSS/low-EPSS noise compression, v3.1<->v4.0 SSVC parity, and VRT monotonicity.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
import gzip
import json
import multiprocessing as mp
import os
from pathlib import Path
import pickle
import re
import statistics
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request
import zipfile

_POC_HOST_SUFFIXES = (
    "exploit-db.com",
    "packetstormsecurity.com",
    "packetstormsecurity.org",
    "packetstormsecurity.net",
    "packetstorm.news",
)


def _is_poc_ref_url(url: str) -> bool:
    if not url:
        return False
    parsed = urllib.parse.urlsplit(url.strip())
    if (parsed.scheme or "").lower() not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return False
    if any(host == dom or host.endswith(f".{dom}") for dom in _POC_HOST_SUFFIXES):
        return True
    if host in ("github.com", "raw.githubusercontent.com"):
        path_segments = [seg for seg in (parsed.path or "").lower().split("/") if seg]
        if "nuclei-templates" in path_segments:
            return True
    return False

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from delta_t.calculator import assess_vulnerability  # noqa: E402
from delta_t.cwe import _PROFILES  # noqa: E402
CWE_CATALOG = {f"CWE-{num}" for num in _PROFILES}
from delta_t.repo_intel import RepoTelemetry, collect_repo_telemetry  # noqa: E402

FEED_CACHE = Path.home() / ".cache" / "delta-t" / "census_feeds"
RAW_BENCH_CACHE = Path(__file__).resolve().parent / ".cache" / "raw"
RESULTS_DIR = Path(__file__).resolve().parent / "results"
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X) delta-t-census/0.3.0"
_CWE_RE = re.compile(r"^CWE-(\d+)$")

YEARS = list(range(2017, 2027))
OSV_ECOSYSTEMS = [
    "PyPI",
    "Go",
    "crates.io",
    "Maven",
    "RubyGems",
    "NuGet",
    "Packagist",
    "GitHub%20Actions",
]

# 12 operational postures for exhaustive Bugcrowd VRT x target matrix evaluation
VRT_POSTURES: List[Tuple[str, str, str, str, str]] = [
    ("internet_prod_mt4", "MT4_CI_SERVICE", "internet", "prod", "regulated"),
    ("internet_edge_mt5", "MT5_EDGE_SERVICE", "internet", "prod", "standard"),
    ("internet_hva_mt4", "MT4_HVA_GATEWAY", "internet", "hvasset", "secrets-pii"),
    ("internet_hva_legacy_mt2", "MT2_LEGACY_MONOLITH", "internet", "hvasset", "secrets-pii"),
    ("internet_legacy_mt2", "MT2_LEGACY_MONOLITH", "internet", "prod", "regulated"),
    ("internet_std_mt3", "MT3_STD_SERVICE", "internet", "prod", "standard"),
    ("auth_internet_prod_mt4", "MT4_CI_SERVICE", "auth-internet", "prod", "regulated"),
    ("internal_prod_mt3", "MT3_STD_SERVICE", "internal", "internal", "standard"),
    ("internal_iac_mt2", "MT2_IAC_INFRA", "internal", "prod", "secrets-pii"),
    ("internet_popular_lib_mt4", "MT4_POPULAR_LIB", "internet", "prod", "standard"),
    ("internet_sandbox_mt5", "MT5_EDGE_SERVICE", "internet", "sandbox", "public"),
    ("airgapped_hva_mt2", "MT2_LEGACY_MONOLITH", "airgapped", "hvasset", "secrets-pii"),
]


def _download_bytes(url: str, dest: Path, timeout: int = 90) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and dest.stat().st_size > 256:
        return dest
    tmp = dest.with_suffix(dest.suffix + ".part")
    last_err: Optional[Exception] = None
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read()
            tmp.write_bytes(data)
            tmp.replace(dest)
            return dest
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            time.sleep(2.5 * (attempt + 1))
    raise RuntimeError(f"Failed downloading {url}: {last_err}")


def fetch_all_feeds() -> Dict[str, Path]:
    FEED_CACHE.mkdir(parents=True, exist_ok=True)
    tasks: Dict[str, Tuple[str, Path]] = {
        "epss": (
            "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
            FEED_CACHE / "epss_scores-current.csv.gz",
        ),
        "kev": (
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            FEED_CACHE / "cisa_kev.json",
        ),
        "vrt_tax": (
            "https://raw.githubusercontent.com/bugcrowd/vulnerability-rating-taxonomy/master/vulnerability-rating-taxonomy.json",
            FEED_CACHE / "vrt_taxonomy.json",
        ),
        "vrt_cwe": (
            "https://raw.githubusercontent.com/bugcrowd/vulnerability-rating-taxonomy/master/mappings/cwe/cwe.json",
            FEED_CACHE / "vrt_cwe.json",
        ),
        "vrt_v3": (
            "https://raw.githubusercontent.com/bugcrowd/vulnerability-rating-taxonomy/master/mappings/cvss_v3/cvss_v3.json",
            FEED_CACHE / "vrt_cvss3.json",
        ),
        "vrt_v4": (
            "https://raw.githubusercontent.com/bugcrowd/vulnerability-rating-taxonomy/master/mappings/cvss_v4/cvss_v4.json",
            FEED_CACHE / "vrt_cvss4.json",
        ),
    }
    # Reuse already cached nvd_has_kev_0.json if available, else fetch from NVD
    local_has_kev = RAW_BENCH_CACHE / "nvd_has_kev_0.json"
    if local_has_kev.exists() and local_has_kev.stat().st_size > 1000:
        (FEED_CACHE / "nvd_has_kev.json").write_bytes(local_has_kev.read_bytes())
    else:
        tasks["nvd_has_kev"] = (
            "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev&resultsPerPage=2000&startIndex=0",
            FEED_CACHE / "nvd_has_kev.json",
        )

    for yr in YEARS:
        tasks[f"nvd_{yr}"] = (
            f"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{yr}.json.gz",
            FEED_CACHE / f"nvdcve-2.0-{yr}.json.gz",
        )
    for eco in OSV_ECOSYSTEMS:
        safe = eco.replace("%20", "_").replace(".", "_")
        tasks[f"osv_{safe}"] = (
            f"https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip",
            FEED_CACHE / f"osv_{safe}.zip",
        )

    paths: Dict[str, Path] = {}
    if (FEED_CACHE / "nvd_has_kev.json").exists():
        paths["nvd_has_kev"] = FEED_CACHE / "nvd_has_kev.json"

    t0 = time.perf_counter()
    print(f"[1/4] Fetching / verifying {len(tasks)} bulk threat-intel archives in {FEED_CACHE}...", flush=True)
    with ThreadPoolExecutor(max_workers=5) as pool:
        futs = {pool.submit(_download_bytes, url, dest): key for key, (url, dest) in tasks.items()}
        done_n = 0
        for fut in as_completed(futs):
            key = futs[fut]
            p = fut.result()
            paths[key] = p
            done_n += 1
            if done_n % 5 == 0 or done_n == len(tasks):
                print(f"  ... [{done_n}/{len(tasks)}] ready (latest: {p.name}, {p.stat().st_size / 1e6:.2f} MB)", flush=True)
    print(f"  -> All archives ready in {time.perf_counter() - t0:.1f}s.", flush=True)
    return paths


def load_epss_and_kev(paths: Dict[str, Path]) -> Tuple[Dict[str, Tuple[float, float]], Dict[str, Dict[str, Any]]]:
    epss_map: Dict[str, Tuple[float, float]] = {}
    with gzip.open(paths["epss"], "rt", encoding="utf-8") as fh:
        for line in fh:
            if not line.startswith("CVE-"):
                continue
            parts = line.strip().split(",")
            if len(parts) >= 3:
                try:
                    epss_map[parts[0]] = (float(parts[1]), float(parts[2]))
                except ValueError:
                    pass

    kev_doc = json.loads(paths["kev"].read_text(encoding="utf-8"))
    kev_map: Dict[str, Dict[str, Any]] = {}
    for v in kev_doc.get("vulnerabilities", []):
        cid = v.get("cveID")
        if cid:
            kev_map[cid] = {
                "date_added": v.get("dateAdded") or "",
                "due_date": v.get("dueDate") or "",
                "ransomware": (v.get("knownRansomwareCampaignUse") or "Unknown") == "Known",
                "cwe": next((c for c in (v.get("cwes") or []) if _CWE_RE.match(str(c))), None),
                "vendor": v.get("vendorProject") or "",
                "product": v.get("product") or "",
                "name": v.get("vulnerabilityName") or "",
            }
    print(f"  -> Loaded {len(epss_map):,} EPSS scores and {len(kev_map):,} CISA KEV records.", flush=True)
    return epss_map, kev_map


def _extract_nvd_cwes(cve_obj: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for w in cve_obj.get("weaknesses") or []:
        for desc in w.get("description") or []:
            val = (desc.get("value") or "").strip()
            if _CWE_RE.match(val) and val not in out:
                out.append(val)
    return out


def _extract_nvd_item(
    cve: Dict[str, Any],
    epss_map: Dict[str, Tuple[float, float]],
    kev_map: Dict[str, Dict[str, Any]],
    *,
    allow_v2_cbs_for_kev: bool = False,
) -> List[Dict[str, Any]]:
    """Extract evaluation record(s) from an NVD v2.0 CVE item.

    If a CVE carries BOTH v4.0 and v3.1 (or v3.1 and v3.0), emits primary record + records dual pairs.
    """
    cid = cve.get("id") or ""
    if not cid.startswith("CVE-"):
        return []
    vuln_status = (cve.get("vulnStatus") or "").lower()
    if "rejected" in vuln_status:
        return []

    cwes = _extract_nvd_cwes(cve)
    kev_info = kev_map.get(cid)
    if not cwes and kev_info and kev_info.get("cwe"):
        cwes = [kev_info["cwe"]]
    cwe_str = ",".join(cwes[:3]) if cwes else "CWE-1035"  # OWASP/NVD generic fallback when CNA omitted CWE

    refs = cve.get("references") or []
    has_poc = any(
        "Exploit" in (r.get("tags") or []) or _is_poc_ref_url(r.get("url") or "")
        for r in refs
    )
    epss_val, epss_pct = epss_map.get(cid, (0.0004, 0.10))
    in_kev = kev_info is not None
    ransomware = bool(kev_info and kev_info["ransomware"])
    try:
        year = int(cid.split("-")[1])
    except (IndexError, ValueError):
        year = 0

    metrics = cve.get("metrics") or {}
    vecs: Dict[str, str] = {}
    for mkey, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        arr = metrics.get(mkey) or []
        if arr:
            # Prefer Primary (NVD) over Secondary (CNA) when multiple entries exist
            chosen = next((x for x in arr if x.get("type") == "Primary"), arr[0])
            raw_v = ((chosen.get("cvssData") or {}).get("vectorString") or "").strip()
            if raw_v:
                vecs[ver] = raw_v

    records: List[Dict[str, Any]] = []
    for ver in ("4.0", "3.1", "3.0"):
        if ver in vecs:
            records.append({
                "id": f"{cid}@v{ver}",
                "cve_id": cid,
                "year": year,
                "family": f"cvss_{ver.replace('.', '')}",
                "cwe": cwe_str,
                "raw_cwes": cwes,
                "cvss": vecs[ver],
                "epss": epss_val,
                "epss_pct": epss_pct,
                "in_kev": in_kev,
                "ransomware": ransomware,
                "has_poc": has_poc,
                "paired_v31": vecs.get("3.1") if ver == "4.0" else None,
                "source": "nvd",
            })

    # Pre-2017 historical KEVs that only have CVSS v2 numeric baseScore -> test numeric CBS mode!
    if not records and allow_v2_cbs_for_kev and in_kev:
        v2_arr = metrics.get("cvssMetricV2") or []
        if v2_arr:
            bs = (v2_arr[0].get("cvssData") or {}).get("baseScore")
            if bs is not None:
                records.append({
                    "id": f"{cid}@cbs_v2",
                    "cve_id": cid,
                    "year": year,
                    "family": "cbs_historical_kev",
                    "cwe": cwe_str,
                    "raw_cwes": cwes,
                    "cvss": str(bs),
                    "epss": epss_val,
                    "epss_pct": epss_pct,
                    "in_kev": True,
                    "ransomware": ransomware,
                    "has_poc": True,
                    "paired_v31": None,
                    "source": "nvd_historical_kev",
                })
    return records


def build_census_records(
    paths: Dict[str, Path],
    epss_map: Dict[str, Tuple[float, float]],
    kev_map: Dict[str, Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, int]]:
    pkl_cache = FEED_CACHE / "indexed_census_v1.pkl"
    if pkl_cache.exists() and pkl_cache.stat().st_size > 1_000_000:
        t0 = time.perf_counter()
        with pkl_cache.open("rb") as fh:
            cve_records, vrt_records, raw_stats = pickle.load(fh)
        print(
            f"[2/4] Loaded cached {len(cve_records):,} CVE/GHSA records + {len(vrt_records):,} VRT records in {time.perf_counter() - t0:.2f}s.",
            flush=True,
        )
        return cve_records, vrt_records, raw_stats

    print("[2/4] Indexing 2017–2026 NVD feeds + pre-2017 KEVs + OSV CVSS v4.0 + Exhaustive Bugcrowd VRT...", flush=True)
    t0 = time.perf_counter()
    by_record_id: Dict[str, Dict[str, Any]] = {}
    seen_cves: set[str] = set()
    raw_stats: Counter[str] = Counter()

    # A. 2017–2026 NVD yearly feeds
    for yr in YEARS:
        gz_path = paths[f"nvd_{yr}"]
        with gzip.open(gz_path, "rt", encoding="utf-8") as fh:
            doc = json.load(fh)
        vulns = doc.get("vulnerabilities") or []
        yr_added = 0
        for item in vulns:
            cve = item.get("cve") or {}
            recs = _extract_nvd_item(cve, epss_map, kev_map, allow_v2_cbs_for_kev=True)
            if not recs:
                raw_stats["nvd_skipped_rejected_or_unscored"] += 1
                continue
            seen_cves.add(cve.get("id", ""))
            for r in recs:
                by_record_id[r["id"]] = r
                yr_added += 1
        print(f"  ... NVD {yr}: {len(vulns):,} total items -> {yr_added:,} scored vector records", flush=True)

    # B. Pre-2017 historical CISA KEVs from nvd_has_kev.json (e.g. Heartbleed, Shellshock, Dirty COW, MS08-067)
    hist_kev_added = 0
    if "nvd_has_kev" in paths:
        doc = json.loads(paths["nvd_has_kev"].read_text(encoding="utf-8"))
        for item in doc.get("vulnerabilities") or []:
            cve = item.get("cve") or {}
            cid = cve.get("id") or ""
            if cid in seen_cves:
                continue
            recs = _extract_nvd_item(cve, epss_map, kev_map, allow_v2_cbs_for_kev=True)
            for r in recs:
                r["historical_pre2017_kev"] = True
                by_record_id[r["id"]] = r
                hist_kev_added += 1
            if recs:
                seen_cves.add(cid)
    print(f"  ... Historical pre-2017 CISA KEV legends added: {hist_kev_added:,} records", flush=True)

    # C. OSV / GitHub Advisory Database zips -> harvest real-world CVSS v4.0 (+ paired v3.1) advisories
    osv_v4_added = 0
    for key, zpath in sorted(paths.items()):
        if not key.startswith("osv_"):
            continue
        with zipfile.ZipFile(zpath, "r") as zf:
            for name in zf.namelist():
                if not name.endswith(".json"):
                    continue
                try:
                    adv = json.loads(zf.read(name))
                except Exception:  # noqa: BLE001
                    continue
                if adv.get("withdrawn"):
                    continue
                sev_list = adv.get("severity") or []
                v4_vec = None
                v3_vec = None
                for s in sev_list:
                    st = (s.get("type") or "").upper()
                    sc = (s.get("score") or "").strip()
                    if st == "CVSS_V4" and sc.startswith("CVSS:4.0/"):
                        v4_vec = sc
                    elif st == "CVSS_V3" and sc.startswith("CVSS:3.1/"):
                        v3_vec = sc
                if not v4_vec:
                    continue
                aid = adv.get("id") or ""
                aliases = adv.get("aliases") or []
                cve_id = next((a for a in ([aid] + aliases) if isinstance(a, str) and a.startswith("CVE-")), None)
                rec_key = f"{cve_id or aid}@v4.0"
                if rec_key in by_record_id:
                    if v3_vec and not by_record_id[rec_key].get("paired_v31"):
                        by_record_id[rec_key]["paired_v31"] = v3_vec
                    continue
                db_spec = adv.get("database_specific") or {}
                cwes = [c for c in (db_spec.get("cwe_ids") or []) if isinstance(c, str) and _CWE_RE.match(c)]
                cwe_str = ",".join(cwes[:3]) if cwes else "CWE-1035"
                refs = adv.get("references") or []
                has_poc = any(
                    r.get("type") == "EXPLOIT"
                    or "exploit" in (r.get("url") or "").lower()
                    or "poc" in (r.get("url") or "").lower()
                    for r in refs
                    if isinstance(r, dict)
                )
                epss_val, epss_pct = epss_map.get(cve_id or "", (0.0005, 0.12))
                kev_info = kev_map.get(cve_id or "")
                pub = (adv.get("published") or "")[:4]
                year = int(pub) if pub.isdigit() else 2024
                by_record_id[rec_key] = {
                    "id": rec_key,
                    "cve_id": cve_id or aid,
                    "ghsa_id": aid if aid.startswith("GHSA-") else None,
                    "year": year,
                    "family": "cvss_40",
                    "cwe": cwe_str,
                    "raw_cwes": cwes,
                    "cvss": v4_vec,
                    "epss": epss_val,
                    "epss_pct": epss_pct,
                    "in_kev": kev_info is not None,
                    "ransomware": bool(kev_info and kev_info["ransomware"]),
                    "has_poc": has_poc,
                    "paired_v31": v3_vec,
                    "source": "osv_ghsa",
                }
                osv_v4_added += 1
    print(f"  ... OSV / GitHub Reviewed CVSS v4.0 advisories added: {osv_v4_added:,}", flush=True)

    # Also merge cached ghsa_v40.json if present for any non-OSV ecosystem advisories (e.g. C/C++/Linux/Swift)
    cached_ghsa = RAW_BENCH_CACHE / "ghsa_v40.json"
    if cached_ghsa.exists():
        for g in json.loads(cached_ghsa.read_text(encoding="utf-8")):
            cid = g.get("cve_id") or g.get("ghsa_id")
            rec_key = f"{cid}@v4.0"
            if rec_key not in by_record_id:
                epss_val, epss_pct = epss_map.get(g.get("cve_id") or "", (0.0005, 0.12))
                kev_info = kev_map.get(g.get("cve_id") or "")
                by_record_id[rec_key] = {
                    "id": rec_key,
                    "cve_id": cid,
                    "ghsa_id": g.get("ghsa_id"),
                    "year": 2024,
                    "family": "cvss_40",
                    "cwe": g.get("all_cwes") or g["cwe"],
                    "raw_cwes": [g["cwe"]],
                    "cvss": g["cvss"],
                    "epss": epss_val,
                    "epss_pct": epss_pct,
                    "in_kev": kev_info is not None,
                    "ransomware": bool(kev_info and kev_info["ransomware"]),
                    "has_poc": bool(g.get("has_poc")),
                    "paired_v31": g.get("paired_cvss_v31"),
                    "source": "ghsa_api",
                }

    # D. 100% Exhaustive Bugcrowd Official VRT x 12 target postures
    vrt_doc = json.loads(paths["vrt_tax"].read_text(encoding="utf-8"))
    cwe_doc = json.loads(paths["vrt_cwe"].read_text(encoding="utf-8"))
    v3_doc = json.loads(paths["vrt_v3"].read_text(encoding="utf-8"))
    v4_doc = json.loads(paths["vrt_v4"].read_text(encoding="utf-8"))

    def flatten_map(nodes: List[Dict[str, Any]], key: str, prefix: str = "", inherited: Any = None, out: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if out is None:
            out = {}
        for n in nodes:
            path = f"{prefix}.{n['id']}" if prefix else n["id"]
            val = n.get(key) or inherited
            if val:
                out[path] = val
            if n.get("children"):
                flatten_map(n["children"], key, path, val, out)
        return out

    cwe_map = flatten_map(cwe_doc["content"], "cwe")
    v3_map = flatten_map(v3_doc["content"], "cvss_v3")
    v4_map = flatten_map(v4_doc["content"], "cvss_v4")
    p_default_cvss = {
        1: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        2: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        3: "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N",
        4: "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
        5: "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
    }

    def lookup_prefix(mapping: Dict[str, Any], dotted: str) -> Any:
        parts = dotted.split(".")
        for end in range(len(parts), 0, -1):
            cand = ".".join(parts[:end])
            if cand in mapping:
                return mapping[cand]
        return None

    vrt_leaves: List[Dict[str, Any]] = []

    def walk_vrt(nodes: List[Dict[str, Any]], prefix: str = "", inh_prio: Optional[int] = None) -> None:
        for n in nodes:
            path = f"{prefix}.{n['id']}" if prefix else n["id"]
            prio = n.get("priority") if n.get("priority") is not None else inh_prio
            if n.get("children"):
                walk_vrt(n["children"], path, prio)
            elif prio in (1, 2, 3, 4, 5):
                cwes = [c for c in (lookup_prefix(cwe_map, path) or []) if isinstance(c, str) and _CWE_RE.match(c)]
                if not cwes:
                    continue
                raw_v3 = lookup_prefix(v3_map, path) or p_default_cvss[prio]
                if not raw_v3.startswith("CVSS:"):
                    raw_v3 = f"CVSS:3.1/{raw_v3}"
                raw_v4 = lookup_prefix(v4_map, path)
                if raw_v4 and not raw_v4.startswith("CVSS:"):
                    raw_v4 = f"CVSS:4.0/{raw_v4}"
                vrt_leaves.append({
                    "vrt_id": path,
                    "priority": prio,
                    "cwe": cwes[0],
                    "cvss": raw_v3,
                    "cvss_v4": raw_v4,
                    "epss": {1: 0.15, 2: 0.04, 3: 0.008, 4: 0.002, 5: 0.0005}[prio],
                    "has_poc": prio == 1,
                })

    walk_vrt(vrt_doc["content"])
    vrt_records: List[Dict[str, Any]] = []
    for leaf in vrt_leaves:
        for p_name, fix_key, exp, mtier, dsens in VRT_POSTURES:
            vrt_records.append({
                "id": f"VRT:P{leaf['priority']}:{leaf['vrt_id']}@{p_name}",
                "vrt_id": leaf["vrt_id"],
                "priority": leaf["priority"],
                "posture": p_name,
                "fixture": fix_key,
                "exposure": exp,
                "mission_tier": mtier,
                "data_sensitivity": dsens,
                "cwe": leaf["cwe"],
                "cvss": leaf["cvss"],
                "epss": leaf["epss"],
                "has_poc": leaf["has_poc"],
            })

    cve_records = list(by_record_id.values())
    raw_stats["unique_cves"] = len(seen_cves)
    raw_stats["cve_vector_records"] = len(cve_records)
    raw_stats["vrt_leaves"] = len(vrt_leaves)
    raw_stats["vrt_matrix_records"] = len(vrt_records)
    print(
        f"  -> Indexed {len(cve_records):,} real CVE/GHSA vector records ({len(seen_cves):,} unique CVEs) "
        f"+ {len(vrt_records):,} exhaustive Bugcrowd VRT posture records in {time.perf_counter() - t0:.1f}s.",
        flush=True,
    )
    with pkl_cache.open("wb") as fh:
        pickle.dump((cve_records, vrt_records, raw_stats), fh, protocol=pickle.HIGHEST_PROTOCOL)
    return cve_records, vrt_records, dict(raw_stats)


# --- Worker Globals for Zero-Overhead Multiprocessing ---
_WORKER_TELEMETRY: Dict[str, RepoTelemetry] = {}


def _init_worker(tel_map: Dict[str, RepoTelemetry]) -> None:
    global _WORKER_TELEMETRY
    _WORKER_TELEMETRY = tel_map


def _eval_cve_chunk(chunk: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Evaluate a chunk of real CVE records on standard internet prod posture + audit dual v3.1/v4.0 parity."""
    tel = _WORKER_TELEMETRY["MT4_CI_SERVICE"]
    agg: Dict[str, Any] = {
        "evaluated": 0,
        "parse_errors": [],
        "calc_errors": [],
        "by_family": Counter(),
        "by_year": Counter(),
        "ssvc_by_family": defaultdict(Counter),
        "ooda_by_family": defaultdict(Counter),
        "kev_total": 0,
        "kev_act_attend": 0,
        "kev_cvss9": 0,
        "kev_cvss7": 0,
        "kev_net_total": 0,
        "kev_net_act_attend": 0,
        "kev_missed_samples": [],
        "ransomware_total": 0,
        "ransomware_act_attend": 0,
        "ransomware_act": 0,
        "noise_cvss7_low_epss_total": 0,
        "noise_cvss7_compressed": 0,
        "noise_nonsafety_cvss7_total": 0,
        "noise_nonsafety_cvss7_compressed": 0,
        "noise_cvss9_low_epss_total": 0,
        "noise_cvss9_compressed": 0,
        "noise_nonsafety_cvss9_total": 0,
        "noise_nonsafety_cvss9_compressed": 0,
        "noise_leaks": [],
        "med_cvss_exploited_total": 0,
        "med_cvss_captured": 0,
        "dual_v31_v40_total": 0,
        "dual_v31_v40_exact_ssvc": 0,
        "dual_v31_v40_within_1_tier": 0,
        "dual_v31_v40_aligned_total": 0,
        "dual_v31_v40_aligned_exact": 0,
        "dual_mismatches": [],
        "uncataloged_cwes": Counter(),
        "cataloged_cwe_hits": 0,
        "explicit_cwe_total": 0,
    }
    ssvc_rank = {"TRACK": 1, "TRACK*": 2, "ATTEND": 3, "ACT": 4}

    for rec in chunk:
        fam = rec["family"]
        for c in rec.get("raw_cwes") or []:
            agg["explicit_cwe_total"] += 1
            if c in CWE_CATALOG:
                agg["cataloged_cwe_hits"] += 1
            elif c not in ("CWE-noinfo", "CWE-Other"):
                agg["uncataloged_cwes"][c] += 1

        cvss_str = rec["cvss"]
        if fam != "cbs_historical_kev" and not cvss_str.startswith("CVSS:"):
            ver_tag = {"cvss_40": "4.0", "cvss_31": "3.1", "cvss_30": "3.0"}.get(fam, "3.1")
            cvss_str = f"CVSS:{ver_tag}/{cvss_str}"

        try:
            res = assess_vulnerability(
                repo_target="census/mt4_ci_service",
                precollected_repo=tel,
                cwe=rec["cwe"],
                cvss=cvss_str,
                epss=rec["epss"],
                epss_percentile=rec.get("epss_pct"),
                in_kev=rec["in_kev"],
                kev_ransomware=rec["ransomware"],
                has_poc=rec["has_poc"],
                exposure="internet",
                mission_tier="prod",
                data_sensitivity="regulated",
                offline=True,
                use_cache=False,
            )
        except ValueError as exc:
            if len(agg["parse_errors"]) < 25:
                agg["parse_errors"].append({"id": rec["id"], "cvss": cvss_str, "cwe": rec["cwe"], "err": str(exc)})
            agg["by_family"][f"{fam}_invalid_vector"] += 1
            continue
        except Exception as exc:  # noqa: BLE001
            if len(agg["calc_errors"]) < 25:
                agg["calc_errors"].append({"id": rec["id"], "cvss": cvss_str, "cwe": rec["cwe"], "err": repr(exc)})
            continue

        agg["evaluated"] += 1
        agg["by_family"][fam] += 1
        agg["by_year"][str(rec["year"])] += 1
        ssvc = res.carver_v.ssvc_decision
        ooda = res.carver_v.ooda.status if res.carver_v.ooda else "NONE"
        agg["ssvc_by_family"][fam][ssvc] += 1
        agg["ooda_by_family"][fam][ooda] += 1

        bs = res.cvss.base_score
        av = res.cvss.metrics.get("AV", "N")

        if rec["in_kev"]:
            agg["kev_total"] += 1
            if ssvc in ("ACT", "ATTEND"):
                agg["kev_act_attend"] += 1
            elif len(agg["kev_missed_samples"]) < 15:
                agg["kev_missed_samples"].append({
                    "id": rec["id"],
                    "cwe": rec["cwe"],
                    "cvss": cvss_str,
                    "base": bs,
                    "av": av,
                    "ssvc": ssvc,
                    "carver": res.carver_v.raw_total,
                })
            if bs >= 9.0:
                agg["kev_cvss9"] += 1
            if bs >= 7.0:
                agg["kev_cvss7"] += 1
            if av in ("N", "A") or not res.cvss.metrics_known:
                agg["kev_net_total"] += 1
                if ssvc in ("ACT", "ATTEND"):
                    agg["kev_net_act_attend"] += 1

        if rec["ransomware"]:
            agg["ransomware_total"] += 1
            if ssvc in ("ACT", "ATTEND"):
                agg["ransomware_act_attend"] += 1
            if ssvc == "ACT":
                agg["ransomware_act"] += 1

        if not rec["in_kev"] and not rec["has_poc"] and rec["epss"] < 0.01:
            is_safety = bool(res.cvss.safety_impact)
            if bs >= 7.0:
                agg["noise_cvss7_low_epss_total"] += 1
                if not is_safety:
                    agg["noise_nonsafety_cvss7_total"] += 1
                if ssvc in ("TRACK", "TRACK*"):
                    agg["noise_cvss7_compressed"] += 1
                    if not is_safety:
                        agg["noise_nonsafety_cvss7_compressed"] += 1
                elif len(agg["noise_leaks"]) < 15:
                    agg["noise_leaks"].append({
                        "id": rec["id"],
                        "cwe": rec["cwe"],
                        "cvss": cvss_str,
                        "base": bs,
                        "epss": rec["epss"],
                        "safety_impact": is_safety,
                        "ssvc": ssvc,
                    })
            if bs >= 9.0:
                agg["noise_cvss9_low_epss_total"] += 1
                if not is_safety:
                    agg["noise_nonsafety_cvss9_total"] += 1
                if ssvc in ("TRACK", "TRACK*"):
                    agg["noise_cvss9_compressed"] += 1
                    if not is_safety:
                        agg["noise_nonsafety_cvss9_compressed"] += 1

        if 4.0 <= bs < 7.0 and (rec["in_kev"] or rec["epss"] >= 0.20):
            agg["med_cvss_exploited_total"] += 1
            if ssvc in ("ACT", "ATTEND"):
                agg["med_cvss_captured"] += 1

        # Dual CVSS v4.0 <-> CVSS v3.1 cross-version SSVC parity check
        paired_v31 = rec.get("paired_v31")
        if fam == "cvss_40" and paired_v31:
            try:
                res31 = assess_vulnerability(
                    repo_target="census/mt4_ci_service",
                    precollected_repo=tel,
                    cwe=rec["cwe"],
                    cvss=paired_v31 if paired_v31.startswith("CVSS:") else f"CVSS:3.1/{paired_v31}",
                    epss=rec["epss"],
                    epss_percentile=rec.get("epss_pct"),
                    in_kev=rec["in_kev"],
                    kev_ransomware=rec["ransomware"],
                    has_poc=rec["has_poc"],
                    exposure="internet",
                    mission_tier="prod",
                    data_sensitivity="regulated",
                    offline=True,
                    use_cache=False,
                )
                agg["dual_v31_v40_total"] += 1
                d4 = ssvc_rank[ssvc]
                d3 = ssvc_rank[res31.carver_v.ssvc_decision]
                if d4 == d3:
                    agg["dual_v31_v40_exact_ssvc"] += 1
                if abs(d4 - d3) <= 1:
                    agg["dual_v31_v40_within_1_tier"] += 1
                # Also check metric-aligned subset (where v4 CNA and v3.1 CNA agreed on AV and C&I=H)
                v4_ci_high = (res.cvss.conf_impact == "H" and res.cvss.integ_impact == "H") or res.cvss.subsequent_high
                v3_ci_high = (res31.cvss.conf_impact == "H" and res31.cvss.integ_impact == "H") or res31.cvss.subsequent_high
                if (
                    res.cvss.attack_vector == res31.cvss.attack_vector
                    and v4_ci_high == v3_ci_high
                    and not res.cvss.safety_impact
                    and res.cvss.exploit_maturity == res31.cvss.exploit_maturity
                ):
                    agg["dual_v31_v40_aligned_total"] += 1
                    if d4 == d3:
                        agg["dual_v31_v40_aligned_exact"] += 1
                if d4 != d3 and len(agg["dual_mismatches"]) < 20:
                    agg["dual_mismatches"].append({
                        "id": rec["id"],
                        "cwe": rec["cwe"],
                        "v4": cvss_str,
                        "v31": paired_v31,
                        "ssvc_v4": ssvc,
                        "ssvc_v31": res31.carver_v.ssvc_decision,
                        "carver_v4": res.carver_v.raw_total,
                        "carver_v31": res31.carver_v.raw_total,
                    })
            except ValueError:
                pass

    # Convert defaultdicts for clean pickle transfer
    agg["ssvc_by_family"] = {k: dict(v) for k, v in agg["ssvc_by_family"].items()}
    agg["ooda_by_family"] = {k: dict(v) for k, v in agg["ooda_by_family"].items()}
    agg["by_family"] = dict(agg["by_family"])
    agg["by_year"] = dict(agg["by_year"])
    agg["uncataloged_cwes"] = dict(agg["uncataloged_cwes"])
    return agg


def _rank_data(vals: Sequence[float]) -> List[float]:
    n = len(vals)
    indexed = sorted(enumerate(vals), key=lambda x: x[1])
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and indexed[j + 1][1] == indexed[i][1]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[indexed[k][0]] = avg_rank
        i = j + 1
    return ranks


def spearman_corr(xs: Sequence[float], ys: Sequence[float]) -> float:
    if len(xs) < 3:
        return 0.0
    rx = _rank_data(xs)
    ry = _rank_data(ys)
    mx = sum(rx) / len(rx)
    my = sum(ry) / len(ry)
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry, strict=False))
    den_x = sum((a - mx) ** 2 for a in rx) ** 0.5
    den_y = sum((b - my) ** 2 for b in ry) ** 0.5
    return num / (den_x * den_y) if den_x > 0 and den_y > 0 else 0.0


def _build_fixture_telemetry() -> Dict[str, RepoTelemetry]:
    from run_benchmark import _build_fixture_repos  # reuse exact verified fixture builders

    with tempfile.TemporaryDirectory(prefix="delta_t_census_fixtures_") as tmp:
        paths = _build_fixture_repos(Path(tmp))
        return {name: collect_repo_telemetry(p, offline=True, use_cache=False) for name, p in paths.items()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=max(2, os.cpu_count() or 4))
    ap.add_argument("--out", type=str, default=str(RESULTS_DIR / "census_2017_2026_summary.json"))
    ap.add_argument("--gz-archive", type=str, default=str(FEED_CACHE / "census_2017_2026_full_report.json.gz"))
    args = ap.parse_args()

    t_start = time.perf_counter()
    paths = fetch_all_feeds()
    epss_map, kev_map = load_epss_and_kev(paths)
    cve_records, vrt_records, raw_stats = build_census_records(paths, epss_map, kev_map)

    tel_map = _build_fixture_telemetry()

    print(f"[3/4] Running multi-core Δt census across {len(cve_records):,} real CVE/GHSA records ({args.workers} workers)...", flush=True)
    t_eval = time.perf_counter()
    chunk_size = 4000
    chunks = [cve_records[i : i + chunk_size] for i in range(0, len(cve_records), chunk_size)]

    merged: Dict[str, Any] = {
        "evaluated": 0,
        "parse_errors": [],
        "calc_errors": [],
        "by_family": Counter(),
        "by_year": Counter(),
        "ssvc_by_family": defaultdict(Counter),
        "ooda_by_family": defaultdict(Counter),
        "kev_total": 0,
        "kev_act_attend": 0,
        "kev_cvss9": 0,
        "kev_cvss7": 0,
        "kev_net_total": 0,
        "kev_net_act_attend": 0,
        "kev_missed_samples": [],
        "ransomware_total": 0,
        "ransomware_act_attend": 0,
        "ransomware_act": 0,
        "noise_cvss7_low_epss_total": 0,
        "noise_cvss7_compressed": 0,
        "noise_nonsafety_cvss7_total": 0,
        "noise_nonsafety_cvss7_compressed": 0,
        "noise_cvss9_low_epss_total": 0,
        "noise_cvss9_compressed": 0,
        "noise_nonsafety_cvss9_total": 0,
        "noise_nonsafety_cvss9_compressed": 0,
        "noise_leaks": [],
        "med_cvss_exploited_total": 0,
        "med_cvss_captured": 0,
        "dual_v31_v40_total": 0,
        "dual_v31_v40_exact_ssvc": 0,
        "dual_v31_v40_within_1_tier": 0,
        "dual_v31_v40_aligned_total": 0,
        "dual_v31_v40_aligned_exact": 0,
        "dual_mismatches": [],
        "uncataloged_cwes": Counter(),
        "cataloged_cwe_hits": 0,
        "explicit_cwe_total": 0,
    }

    ctx = mp.get_context("fork") if "fork" in mp.get_all_start_methods() else mp.get_context("spawn")
    with ctx.Pool(processes=args.workers, initializer=_init_worker, initargs=(tel_map,)) as pool:
        for sub in pool.imap_unordered(_eval_cve_chunk, chunks):
            merged["evaluated"] += sub["evaluated"]
            for k in (
                "kev_total",
                "kev_act_attend",
                "kev_cvss9",
                "kev_cvss7",
                "kev_net_total",
                "kev_net_act_attend",
                "ransomware_total",
                "ransomware_act_attend",
                "ransomware_act",
                "noise_cvss7_low_epss_total",
                "noise_cvss7_compressed",
                "noise_nonsafety_cvss7_total",
                "noise_nonsafety_cvss7_compressed",
                "noise_cvss9_low_epss_total",
                "noise_cvss9_compressed",
                "noise_nonsafety_cvss9_total",
                "noise_nonsafety_cvss9_compressed",
                "med_cvss_exploited_total",
                "med_cvss_captured",
                "dual_v31_v40_total",
                "dual_v31_v40_exact_ssvc",
                "dual_v31_v40_within_1_tier",
                "dual_v31_v40_aligned_total",
                "dual_v31_v40_aligned_exact",
                "cataloged_cwe_hits",
                "explicit_cwe_total",
            ):
                merged[k] += sub[k]
            merged["by_family"].update(sub["by_family"])
            merged["by_year"].update(sub["by_year"])
            merged["uncataloged_cwes"].update(sub["uncataloged_cwes"])
            for fam, cnts in sub["ssvc_by_family"].items():
                merged["ssvc_by_family"][fam].update(cnts)
            for fam, cnts in sub["ooda_by_family"].items():
                merged["ooda_by_family"][fam].update(cnts)
            for list_key in ("parse_errors", "calc_errors", "kev_missed_samples", "noise_leaks", "dual_mismatches"):
                if len(merged[list_key]) < 30:
                    merged[list_key].extend(sub[list_key][: 30 - len(merged[list_key])])

    cve_eval_sec = time.perf_counter() - t_eval
    rate = merged["evaluated"] / max(0.001, cve_eval_sec)
    print(
        f"  -> Evaluated {merged['evaluated']:,} CVE/GHSA vectors (+ {merged['dual_v31_v40_total']:,} dual v3.1 pairs) "
        f"in {cve_eval_sec:.2f}s ({rate:,.0f} assessments/sec)! calc_errors={len(merged['calc_errors'])}",
        flush=True,
    )

    # Evaluate 100% exhaustive Bugcrowd VRT x 12 target postures
    print(f"[4/4] Evaluating {len(vrt_records):,} exhaustive Bugcrowd VRT x 12 posture cases...", flush=True)
    t_vrt = time.perf_counter()
    vrt_by_posture_scores: Dict[str, Tuple[List[float], List[float]]] = defaultdict(lambda: ([], []))
    vrt_tier_carver: Dict[int, List[int]] = defaultdict(list)
    vrt_tier_dt: Dict[int, List[float]] = defaultdict(list)
    vrt_ssvc_counts: Counter[str] = Counter()

    for vr in vrt_records:
        res = assess_vulnerability(
            repo_target=f"vrt/{vr['fixture']}",
            precollected_repo=tel_map[vr["fixture"]],
            cwe=vr["cwe"],
            cvss=vr["cvss"],
            epss=vr["epss"],
            in_kev=False,
            has_poc=vr["has_poc"],
            exposure=vr["exposure"],
            mission_tier=vr["mission_tier"],
            data_sensitivity=vr["data_sensitivity"],
            offline=True,
            use_cache=False,
        )
        vrt_ssvc_counts[res.carver_v.ssvc_decision] += 1
        xs, ys = vrt_by_posture_scores[vr["posture"]]
        xs.append(float(6 - vr["priority"]))
        ys.append(float(res.carver_v.raw_total))
        if vr["posture"] == "internet_prod_mt4":
            vrt_tier_carver[vr["priority"]].append(res.carver_v.raw_total)
            if res.carver_v.ooda:
                vrt_tier_dt[vr["priority"]].append(res.carver_v.ooda.delta_t_minutes)

    vrt_sec = time.perf_counter() - t_vrt
    vrt_spearman_std = spearman_corr(*vrt_by_posture_scores["internet_prod_mt4"])
    vrt_spearman_by_posture = {p: round(spearman_corr(xs, ys), 4) for p, (xs, ys) in vrt_by_posture_scores.items()}

    def pct(n: int, d: int) -> float:
        return round(100.0 * n / d, 2) if d > 0 else 0.0

    total_assessments = merged["evaluated"] + merged["dual_v31_v40_total"] + len(vrt_records)
    summary = {
        "census_name": "delta_t_2017_2026_all_modern_cvss_and_exhaustive_vrt",
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "total_assessments_executed": total_assessments,
        "unique_cves_indexed": raw_stats["unique_cves"],
        "cve_vector_evaluations": merged["evaluated"],
        "dual_v31_pair_evaluations": merged["dual_v31_v40_total"],
        "exhaustive_vrt_evaluations": len(vrt_records),
        "wall_clock_seconds": round(time.perf_counter() - t_start, 2),
        "eval_cpu_seconds": round(cve_eval_sec + vrt_sec, 2),
        "throughput_assessments_per_sec": round(total_assessments / max(0.001, cve_eval_sec + vrt_sec), 1),
        "zero_calculator_crashes": len(merged["calc_errors"]) == 0,
        "calc_errors_count": len(merged["calc_errors"]),
        "parse_errors_count": len(merged["parse_errors"]),
        "counts_by_family": dict(sorted(merged["by_family"].items())),
        "counts_by_year": dict(sorted(merged["by_year"].items())),
        "ssvc_by_family": {k: dict(v) for k, v in sorted(merged["ssvc_by_family"].items())},
        "ooda_by_family": {k: dict(v) for k, v in sorted(merged["ooda_by_family"].items())},
        "metrics": {
            "kev_total_evaluated": merged["kev_total"],
            "kev_recall_all_pct": pct(merged["kev_act_attend"], merged["kev_total"]),
            "kev_recall_network_pct": pct(merged["kev_net_act_attend"], merged["kev_net_total"]),
            "kev_network_total": merged["kev_net_total"],
            "baseline_cvss_ge_9_kev_recall_pct": pct(merged["kev_cvss9"], merged["kev_total"]),
            "baseline_cvss_ge_7_kev_recall_pct": pct(merged["kev_cvss7"], merged["kev_total"]),
            "ransomware_kev_total": merged["ransomware_total"],
            "ransomware_kev_act_attend_pct": pct(merged["ransomware_act_attend"], merged["ransomware_total"]),
            "ransomware_kev_act_only_pct": pct(merged["ransomware_act"], merged["ransomware_total"]),
            "noise_cvss_ge_7_low_epss_total": merged["noise_cvss7_low_epss_total"],
            "noise_cvss_ge_7_compression_pct": pct(merged["noise_cvss7_compressed"], merged["noise_cvss7_low_epss_total"]),
            "noise_nonsafety_cvss_ge_7_total": merged["noise_nonsafety_cvss7_total"],
            "noise_nonsafety_cvss_ge_7_compression_pct": pct(merged["noise_nonsafety_cvss7_compressed"], merged["noise_nonsafety_cvss7_total"]),
            "noise_cvss_ge_9_low_epss_total": merged["noise_cvss9_low_epss_total"],
            "noise_cvss_ge_9_compression_pct": pct(merged["noise_cvss9_compressed"], merged["noise_cvss9_low_epss_total"]),
            "noise_nonsafety_cvss_ge_9_total": merged["noise_nonsafety_cvss9_total"],
            "noise_nonsafety_cvss_ge_9_compression_pct": pct(merged["noise_nonsafety_cvss9_compressed"], merged["noise_nonsafety_cvss9_total"]),
            "medium_cvss_exploited_total": merged["med_cvss_exploited_total"],
            "medium_cvss_exploited_capture_pct": pct(merged["med_cvss_captured"], merged["med_cvss_exploited_total"]),
            "dual_v31_v40_pairs": merged["dual_v31_v40_total"],
            "dual_v31_v40_exact_ssvc_parity_pct": pct(merged["dual_v31_v40_exact_ssvc"], merged["dual_v31_v40_total"]),
            "dual_v31_v40_within_1_tier_pct": pct(merged["dual_v31_v40_within_1_tier"], merged["dual_v31_v40_total"]),
            "dual_v31_v40_metric_aligned_pairs": merged["dual_v31_v40_aligned_total"],
            "dual_v31_v40_metric_aligned_exact_parity_pct": pct(merged["dual_v31_v40_aligned_exact"], merged["dual_v31_v40_aligned_total"]),
            "explicit_cwe_catalog_hit_rate_pct": pct(merged["cataloged_cwe_hits"], merged["explicit_cwe_total"]),
            "vrt_spearman_internet_prod_mt4": round(vrt_spearman_std, 4),
            "vrt_spearman_by_posture": vrt_spearman_by_posture,
            "vrt_tier_summary_internet_prod": {
                f"P{p}": {
                    "n": len(vrt_tier_carver[p]),
                    "mean_carver": round(statistics.mean(vrt_tier_carver[p]), 2) if vrt_tier_carver[p] else 0.0,
                    "median_carver": round(statistics.median(vrt_tier_carver[p]), 2) if vrt_tier_carver[p] else 0.0,
                    "mean_delta_t_hours": round(statistics.mean(vrt_tier_dt[p]) / 60.0, 2) if vrt_tier_dt[p] else 0.0,
                }
                for p in (1, 2, 3, 4, 5)
            },
        },
        "top_25_uncataloged_cwes": merged["uncataloged_cwes"].most_common(25),
        "diagnostics": {
            "parse_errors_sample": merged["parse_errors"][:15],
            "calc_errors_sample": merged["calc_errors"][:15],
            "kev_missed_sample": merged["kev_missed_samples"][:15],
            "noise_leaks_sample": merged["noise_leaks"][:15],
            "dual_mismatches_sample": merged["dual_mismatches"][:15],
        },
    }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    gz_path = Path(args.gz_archive)
    gz_path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(gz_path, "wt", encoding="utf-8") as gzf:
        json.dump(summary, gzf, indent=2)

    print("\n=== 2017–2026 FULL CENSUS SUMMARY ===", flush=True)
    print(f"Total Assessments Executed : {total_assessments:,} ({summary['throughput_assessments_per_sec']:,.0f}/sec)", flush=True)
    print(f"Unique Real CVEs Indexed   : {raw_stats['unique_cves']:,}", flush=True)
    print(f"Families                   : {summary['counts_by_family']}", flush=True)
    print(f"Calculator Crashes         : {summary['calc_errors_count']} | Malformed Wild Vectors Rejected: {summary['parse_errors_count']}", flush=True)
    m = summary["metrics"]
    print(f"KEV Recall (All / Network) : {m['kev_recall_all_pct']}% ({merged['kev_act_attend']}/{merged['kev_total']}) | Network: {m['kev_recall_network_pct']}% (vs CVSS>=9.0: {m['baseline_cvss_ge_9_kev_recall_pct']}%, CVSS>=7.0: {m['baseline_cvss_ge_7_kev_recall_pct']}%)", flush=True)
    print(f"Ransomware KEV Capture     : {m['ransomware_kev_act_attend_pct']}% ACT+ATTEND ({m['ransomware_kev_act_only_pct']}% ACT)", flush=True)
    print(f"Noise Compression (CVSS>=7): {m['noise_cvss_ge_7_compression_pct']}% ({merged['noise_cvss7_compressed']:,}/{merged['noise_cvss7_low_epss_total']:,}) | CVSS>=9: {m['noise_cvss_ge_9_compression_pct']}% ({merged['noise_cvss9_compressed']:,}/{merged['noise_cvss9_low_epss_total']:,})", flush=True)
    print(f"Dual v3.1 <-> v4.0 Parity  : {m['dual_v31_v40_exact_ssvc_parity_pct']}% exact ({m['dual_v31_v40_within_1_tier_pct']}% within 1 tier, n={m['dual_v31_v40_pairs']:,})", flush=True)
    print(f"Explicit CWE Catalog Hit % : {m['explicit_cwe_catalog_hit_rate_pct']}%", flush=True)
    print(f"Exhaustive VRT Spearman r_s: {m['vrt_spearman_internet_prod_mt4']} (n={len(vrt_records):,})", flush=True)
    print(f"Top Uncataloged CWEs       : {summary['top_25_uncataloged_cwes'][:12]}", flush=True)
    print(f"Saved summary -> {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
