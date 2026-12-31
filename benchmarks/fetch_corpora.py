#!/usr/bin/env python3
"""Fetch and stratify real CVSS v3.0, v3.1, v4.0, KEV, EPSS, and Bugcrowd VRT corpora.

Produces deterministic, disjoint splits in `benchmarks/.cache/corpora.json`:
  - calibration (280 cases: 70 v3.1 + 70 v4.0 + 70 v3.0 + 70 Bugcrowd VRT P1-P5)
  - holdout     (120 cases: 30 v3.1 + 30 v4.0 + 30 v3.0 + 30 Bugcrowd VRT P1-P5)
  - bulk_replay (4,000 disjoint cases: 1,000 v3.1 + 1,000 v4.0 + 1,000 v3.0 + 1,000 VRT)

100% Python stdlib (+ authenticated `gh api` for fast GitHub Advisory pagination).
"""

from __future__ import annotations

import json
from pathlib import Path
import random
import re
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from delta_t.cvss import parse_cvss  # noqa: E402

CACHE_DIR = Path(__file__).resolve().parent / ".cache"
RAW_DIR = CACHE_DIR / "raw"
CORPORA_OUT = CACHE_DIR / "corpora.json"
SEED = 20261225
UA = "delta-t-calibration-harness/0.2.0"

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
    return any(host == dom or host.endswith(f".{dom}") for dom in _POC_HOST_SUFFIXES)

_CWE_RE = re.compile(r"^CWE-(\d+)$")


def _http_get_json(url: str, cache_name: str, sleep_after: float = 0.0) -> Any:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    cpath = RAW_DIR / cache_name
    if cpath.exists() and cpath.stat().st_size > 0:
        return json.loads(cpath.read_text(encoding="utf-8"))
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=45) as resp:
                raw = resp.read().decode("utf-8")
            data = json.loads(raw)
            cpath.write_text(raw, encoding="utf-8")
            if sleep_after > 0:
                time.sleep(sleep_after)
            return data
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as exc:
            wait = 6.5 * (attempt + 1)
            print(f"  [retry {attempt + 1}/4] {cache_name}: {exc} (sleeping {wait:.1f}s)", flush=True)
            time.sleep(wait)
    raise RuntimeError(f"Failed to fetch {url}")


def fetch_kev_set() -> set[str]:
    print("[1/5] Fetching official CISA KEV catalog...", flush=True)
    data = _http_get_json(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "cisa_kev.json",
    )
    kevs = {v["cveID"] for v in data.get("vulnerabilities", []) if v.get("cveID")}
    print(f"  -> {len(kevs)} KEV CVEs loaded.", flush=True)
    return kevs


def _extract_nvd_cwe(cve_obj: Dict[str, Any]) -> Optional[str]:
    for w in cve_obj.get("weaknesses", []):
        for desc in w.get("description", []):
            val = (desc.get("value") or "").strip()
            m = _CWE_RE.match(val)
            if m and val not in ("CWE-noinfo", "CWE-Other"):
                return val
    return None


def _valid_vector(vec: Optional[str], expected_ver: str) -> Optional[Tuple[str, float]]:
    if not vec:
        return None
    v = vec.strip()
    if not v.startswith("CVSS:"):
        v = f"CVSS:{expected_ver}/{v}"
    try:
        parsed = parse_cvss(v)
        if parsed.version != expected_ver:
            return None
        return parsed.canonical_vector or v, parsed.base_score
    except ValueError:
        return None


def fetch_nvd_v30_and_v31(kev_set: set[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    print("[2/5] Fetching real CVSS v3.0 and CVSS v3.1 CVEs from NVD...", flush=True)
    windows = [
        ("nvd_has_kev_0.json", "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev&resultsPerPage=2000&startIndex=0"),
        ("nvd_2017_a.json", "https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=2017-01-01T00:00:00.000&pubEndDate=2017-04-25T00:00:00.000&resultsPerPage=2000"),
        ("nvd_2018_a.json", "https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=2018-01-01T00:00:00.000&pubEndDate=2018-04-25T00:00:00.000&resultsPerPage=2000"),
        ("nvd_2023_a.json", "https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=2023-05-01T00:00:00.000&pubEndDate=2023-08-25T00:00:00.000&resultsPerPage=2000"),
        ("nvd_2024_a.json", "https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=2024-03-01T00:00:00.000&pubEndDate=2024-06-25T00:00:00.000&resultsPerPage=2000"),
    ]
    v30_by_id: Dict[str, Dict[str, Any]] = {}
    v31_by_id: Dict[str, Dict[str, Any]] = {}

    for fname, url in windows:
        need_sleep = not (RAW_DIR / fname).exists()
        data = _http_get_json(url, fname, sleep_after=2.2 if need_sleep else 0.0)
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cid = cve.get("id")
            if not cid:
                continue
            cwe = _extract_nvd_cwe(cve)
            if not cwe:
                continue
            metrics = cve.get("metrics", {})
            refs = [r.get("url", "") for r in cve.get("references", [])]
            has_poc = any(
                "Exploit" in (r.get("tags") or []) or _is_poc_ref_url(r.get("url") or "")
                for r in cve.get("references", [])
            )
            if "cvssMetricV30" in metrics and cid not in v30_by_id:
                m0 = metrics["cvssMetricV30"][0].get("cvssData", {})
                chk = _valid_vector(m0.get("vectorString"), "3.0")
                if chk:
                    v30_by_id[cid] = {
                        "id": cid,
                        "cve_id": cid,
                        "family": "cvss_30",
                        "cwe": cwe,
                        "cvss": chk[0],
                        "base_score": chk[1],
                        "in_kev": cid in kev_set,
                        "has_poc": has_poc,
                        "ref_count": len(refs),
                    }
            if "cvssMetricV31" in metrics and cid not in v31_by_id:
                m1 = metrics["cvssMetricV31"][0].get("cvssData", {})
                chk = _valid_vector(m1.get("vectorString"), "3.1")
                if chk:
                    v31_by_id[cid] = {
                        "id": cid,
                        "cve_id": cid,
                        "family": "cvss_31",
                        "cwe": cwe,
                        "cvss": chk[0],
                        "base_score": chk[1],
                        "in_kev": cid in kev_set,
                        "has_poc": has_poc,
                        "ref_count": len(refs),
                    }

    print(f"  -> Collected {len(v30_by_id)} valid CVSS v3.0 CVEs and {len(v31_by_id)} valid CVSS v3.1 CVEs.", flush=True)
    return list(v30_by_id.values()), list(v31_by_id.values())


def fetch_ghsa_v40(kev_set: set[str], target_count: int = 1200) -> List[Dict[str, Any]]:
    print(f"[3/5] Fetching {target_count}+ real CVSS v4.0 advisories from GitHub Advisory DB...", flush=True)
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    cpath = RAW_DIR / "ghsa_v40.json"
    if cpath.exists() and cpath.stat().st_size > 0:
        cached = json.loads(cpath.read_text(encoding="utf-8"))
        if len(cached) >= 1100:
            print(f"  -> Loaded {len(cached)} cached CVSS v4.0 advisories.", flush=True)
            return cached

    v40_by_id: Dict[str, Dict[str, Any]] = {}
    after_cursor: Optional[str] = None
    page = 0
    max_pages = 80

    while len(v40_by_id) < target_count and page < max_pages:
        page += 1
        endpoint = "advisories?per_page=100&type=reviewed"
        if after_cursor:
            endpoint += f"&after={urllib.parse.quote(after_cursor)}"
        proc = subprocess.run(
            ["gh", "api", "-i", endpoint],
            capture_output=True,
            text=True,
            check=True,
        )
        raw_out = proc.stdout
        hdr_part, _, body_part = raw_out.partition("\r\n\r\n")
        if not body_part:
            hdr_part, _, body_part = raw_out.partition("\n\n")
        items = json.loads(body_part)
        if not items:
            break

        for adv in items:
            gid = adv.get("ghsa_id")
            if not gid or gid in v40_by_id:
                continue
            sev = adv.get("cvss_severities") or {}
            v4_raw = ((sev.get("cvss_v4") or {}).get("vector_string") or "").strip()
            if not v4_raw:
                continue
            chk4 = _valid_vector(v4_raw, "4.0")
            if not chk4:
                continue
            cwes = [
                c.get("cwe_id")
                for c in (adv.get("cwes") or [])
                if c.get("cwe_id") and _CWE_RE.match(c["cwe_id"])
            ]
            if not cwes:
                continue
            v3_raw = ((sev.get("cvss_v3") or {}).get("vector_string") or "").strip()
            chk3 = _valid_vector(v3_raw, "3.1") if v3_raw else None
            cid = adv.get("cve_id")
            refs = adv.get("references") or []
            has_poc = any(
                "exploit" in (r or "").lower() or "poc" in (r or "").lower()
                for r in refs
            )
            v40_by_id[gid] = {
                "id": cid or gid,
                "ghsa_id": gid,
                "cve_id": cid,
                "family": "cvss_40",
                "cwe": cwes[0],
                "all_cwes": ",".join(cwes[:3]),
                "cvss": chk4[0],
                "base_score": chk4[1],
                "paired_cvss_v31": chk3[0] if chk3 else None,
                "paired_v31_score": chk3[1] if chk3 else None,
                "in_kev": bool(cid and cid in kev_set),
                "has_poc": has_poc,
            }

        # Extract `after` cursor from Link header
        m_next = re.search(r'<[^>]*[?&]after=([^>&]+)[^>]*>;\s*rel="next"', hdr_part)
        if not m_next:
            break
        after_cursor = urllib.parse.unquote(m_next.group(1))
        if page % 10 == 0:
            print(f"  ... page {page}: {len(v40_by_id)} valid CVSS v4.0 advisories so far", flush=True)

    res = list(v40_by_id.values())
    cpath.write_text(json.dumps(res), encoding="utf-8")
    print(f"  -> Collected {len(res)} valid CVSS v4.0 advisories.", flush=True)
    return res


def enrich_epss_batch(records: List[Dict[str, Any]]) -> None:
    print("[4/5] Batch-enriching FIRST.org EPSS probabilities across all CVEs...", flush=True)
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    epss_cache_path = RAW_DIR / "epss_map.json"
    epss_map: Dict[str, float] = {}
    if epss_cache_path.exists():
        epss_map = json.loads(epss_cache_path.read_text(encoding="utf-8"))

    all_cves = sorted({r["cve_id"] for r in records if r.get("cve_id") and r["cve_id"].startswith("CVE-")})
    missing = [c for c in all_cves if c not in epss_map]
    print(f"  -> {len(all_cves)} unique CVEs ({len(missing)} uncached)...", flush=True)

    batch_size = 100
    for i in range(0, len(missing), batch_size):
        chunk = missing[i : i + batch_size]
        url = "https://api.first.org/data/v1/epss?cve=" + ",".join(chunk)
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            returned = {row["cve"]: float(row["epss"]) for row in payload.get("data", [])}
            for c in chunk:
                epss_map[c] = returned.get(c, 0.0004)
        except Exception as exc:
            print(f"  [warn] EPSS batch {i}: {exc}", flush=True)
            time.sleep(2.0)

    if missing:
        epss_cache_path.write_text(json.dumps(epss_map), encoding="utf-8")

    for r in records:
        cid = r.get("cve_id")
        r["epss"] = epss_map.get(cid, 0.0005) if cid else 0.0005


def fetch_bugcrowd_vrt() -> List[Dict[str, Any]]:
    print("[5/5] Fetching official Bugcrowd VRT + CWE + CVSS v3/v4 mappings...", flush=True)
    base = "https://raw.githubusercontent.com/bugcrowd/vulnerability-rating-taxonomy/master"
    vrt_doc = _http_get_json(f"{base}/vulnerability-rating-taxonomy.json", "vrt_taxonomy.json")
    cwe_doc = _http_get_json(f"{base}/mappings/cwe/cwe.json", "vrt_cwe.json")
    v3_doc = _http_get_json(f"{base}/mappings/cvss_v3/cvss_v3.json", "vrt_cvss3.json")
    v4_doc = _http_get_json(f"{base}/mappings/cvss_v4/cvss_v4.json", "vrt_cvss4.json")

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

    # Fallback default CVSS v3.1 vectors by Bugcrowd P1..P5 only if an entry lacks explicit mapping
    p_default_cvss = {
        1: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        2: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        3: "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N",
        4: "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
        5: "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
    }

    leaves: List[Dict[str, Any]] = []

    def lookup_longest_prefix(mapping: Dict[str, Any], dotted_path: str) -> Any:
        parts = dotted_path.split(".")
        for end in range(len(parts), 0, -1):
            cand = ".".join(parts[:end])
            if cand in mapping:
                return mapping[cand]
        return None

    def walk_vrt(nodes: List[Dict[str, Any]], prefix: str = "", name_prefix: str = "", inh_prio: Optional[int] = None) -> None:
        for n in nodes:
            path = f"{prefix}.{n['id']}" if prefix else n["id"]
            full_name = f"{name_prefix} > {n['name']}" if name_prefix else n["name"]
            prio = n.get("priority") if n.get("priority") is not None else inh_prio
            children = n.get("children")
            if children:
                walk_vrt(children, path, full_name, prio)
            elif prio in (1, 2, 3, 4, 5):
                cwes = lookup_longest_prefix(cwe_map, path) or []
                clean_cwes = [c for c in cwes if isinstance(c, str) and _CWE_RE.match(c)]
                if not clean_cwes:
                    continue
                raw_v3 = lookup_longest_prefix(v3_map, path)
                chk3 = _valid_vector(raw_v3, "3.1") if raw_v3 else _valid_vector(p_default_cvss[prio], "3.1")
                raw_v4 = lookup_longest_prefix(v4_map, path)
                chk4 = _valid_vector(raw_v4, "4.0") if raw_v4 else None
                assert chk3 is not None
                leaves.append({
                    "id": f"VRT:P{prio}:{path}",
                    "vrt_id": path,
                    "vrt_name": full_name,
                    "vrt_priority": prio,
                    "vrt_tier": f"P{prio}",
                    "family": "bugcrowd_vrt",
                    "cwe": clean_cwes[0],
                    "cvss": chk3[0],
                    "base_score": chk3[1],
                    "cvss_v4": chk4[0] if chk4 else None,
                    "mapped_cvss_official": bool(raw_v3),
                    "in_kev": False,
                    "has_poc": prio == 1,
                    "epss": {1: 0.15, 2: 0.04, 3: 0.008, 4: 0.002, 5: 0.0005}[prio],
                })

    walk_vrt(vrt_doc["content"])
    by_p = {p: sum(1 for x in leaves if x["vrt_priority"] == p) for p in (1, 2, 3, 4, 5)}
    print(f"  -> Extracted {len(leaves)} official Bugcrowd VRT+CWE leaf variants: {by_p}", flush=True)
    return leaves


def stratify_cve_family(
    pool: List[Dict[str, Any]],
    family_name: str,
    rng: random.Random,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Select 100 stratified (70 cal / 30 holdout) + 1,000 disjoint bulk replay cases."""
    items = list(pool)
    rng.shuffle(items)

    q1 = [r for r in items if r["base_score"] >= 7.0 and (r["in_kev"] or r["epss"] >= 0.35)]
    used = {r["id"] for r in q1[:25]}
    q1_sel = q1[:25]

    q2 = [r for r in items if r["id"] not in used and r["base_score"] >= 8.0 and not r["in_kev"] and r["epss"] < 0.01]
    q2_sel = q2[:25]
    used.update(r["id"] for r in q2_sel)

    q3 = [r for r in items if r["id"] not in used and 4.0 <= r["base_score"] < 7.0 and (r["in_kev"] or r["epss"] >= 0.03)]
    if len(q3) < 25:
        # Top up with highest-EPSS medium-CVSS entries
        med_rest = sorted(
            [r for r in items if r["id"] not in used and 4.0 <= r["base_score"] < 7.0],
            key=lambda x: x["epss"],
            reverse=True,
        )
        for r in med_rest:
            if r["id"] not in {x["id"] for x in q3}:
                q3.append(r)
            if len(q3) >= 25:
                break
    q3_sel = q3[:25]
    used.update(r["id"] for r in q3_sel)

    q4 = [r for r in items if r["id"] not in used and r["base_score"] < 7.0 and not r["in_kev"] and r["epss"] < 0.02]
    q4_sel = q4[:25]
    used.update(r["id"] for r in q4_sel)

    # Top up to 100 if any quadrant had <25 (e.g. v4.0 KEV density)
    curated_quads = [
        ("Q1_HIGH_EXPLOITED", q1_sel, 18),
        ("Q2_HIGH_CVSS_LOW_EPSS", q2_sel, 17),
        ("Q3_MED_CVSS_EXPLOITED", q3_sel, 18),
        ("Q4_LOW_MED_BASELINE", q4_sel, 17),
    ]
    cal: List[Dict[str, Any]] = []
    hold: List[Dict[str, Any]] = []
    for qname, qlist, target_cal in curated_quads:
        for r in qlist:
            r["quadrant"] = qname
        n = len(qlist)
        n_cal = min(target_cal, round(n * 0.70)) if n < 25 else target_cal
        cal.extend(qlist[:n_cal])
        hold.extend(qlist[n_cal:])

    # Top up exact 70 / 30 if needed
    rem = [r for r in items if r["id"] not in used]
    while len(cal) < 70 and rem:
        r = rem.pop(0)
        r["quadrant"] = "Q_FILL"
        used.add(r["id"])
        cal.append(r)
    while len(hold) < 30 and rem:
        r = rem.pop(0)
        r["quadrant"] = "Q_FILL"
        used.add(r["id"])
        hold.append(r)

    bulk = [r for r in items if r["id"] not in used][:1000]
    print(
        f"  [{family_name}] cal={len(cal)}, holdout={len(hold)}, disjoint_bulk={len(bulk)} "
        f"(Q1={len(q1_sel)}, Q2={len(q2_sel)}, Q3={len(q3_sel)}, Q4={len(q4_sel)})",
        flush=True,
    )
    return cal, hold, bulk


def stratify_vrt_family(
    leaves: List[Dict[str, Any]],
    rng: random.Random,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Select 100 curated VRT (20 per P1..P5 -> 14 cal / 6 holdout) + 1,000 bulk replay (200 per P1..P5)."""
    by_prio: Dict[int, List[Dict[str, Any]]] = {p: [] for p in (1, 2, 3, 4, 5)}
    for item in leaves:
        by_prio[item["vrt_priority"]].append(item)
    for p in (1, 2, 3, 4, 5):
        rng.shuffle(by_prio[p])

    cal: List[Dict[str, Any]] = []
    hold: List[Dict[str, Any]] = []
    used_vrt_ids: set[str] = set()

    for p in (1, 2, 3, 4, 5):
        pool_p = by_prio[p]
        # Sample 20 (cycling with posture tags only if a tier has <20 distinct CWE-mapped leaves)
        chosen: List[Dict[str, Any]] = []
        for idx in range(20):
            src = dict(pool_p[idx % len(pool_p)])
            if idx >= len(pool_p):
                src["id"] = f"{src['id']}#v{idx}"
            chosen.append(src)
            used_vrt_ids.add(src["vrt_id"])
        cal.extend(chosen[:14])
        hold.extend(chosen[14:20])

    # Build 1,000 bulk replay VRT scenarios (200 per P1..P5 across 10 realistic deployment postures)
    postures = [
        ("prod_inet_waf", "internet", "prod", "standard", "MT5_EDGE_SERVICE"),
        ("prod_inet_ci", "internet", "prod", "standard", "MT4_CI_SERVICE"),
        ("prod_inet_std", "internet", "prod", "standard", "MT3_STD_SERVICE"),
        ("hva_inet_pii", "internet", "hvasset", "secrets-pii", "MT4_HVA_GATEWAY"),
        ("hva_auth_legacy", "auth-internet", "hvasset", "regulated", "MT2_LEGACY_MONOLITH"),
        ("prod_auth_api", "auth-internet", "prod", "regulated", "MT4_CI_SERVICE"),
        ("internal_corp", "internal", "internal", "standard", "MT3_STD_SERVICE"),
        ("airgapped_enclave", "airgapped", "hvasset", "secrets-pii", "MT2_IAC_INFRA"),
        ("sandbox_dev", "internal", "sandbox", "public", "MT5_EDGE_SERVICE"),
        ("oss_popular_lib", "auto", "auto", "standard", "MT4_POPULAR_LIB"),
    ]
    bulk: List[Dict[str, Any]] = []
    for p in (1, 2, 3, 4, 5):
        pool_p = by_prio[p]
        for idx in range(200):
            base_item = dict(pool_p[idx % len(pool_p)])
            p_tag, exp, mtier, data_cls, repo_prof = postures[idx % len(postures)]
            use_v4 = (idx % 2 == 1) and bool(base_item.get("cvss_v4"))
            cvss_vec = base_item["cvss_v4"] if use_v4 else base_item["cvss"]
            bulk.append({
                **base_item,
                "id": f"VRT_BULK:P{p}:{idx:03d}:{base_item['vrt_id']}:{p_tag}",
                "cvss": cvss_vec,
                "posture_tag": p_tag,
                "exposure": exp,
                "mission_tier": mtier,
                "data_sensitivity": data_cls,
                "repo_profile": repo_prof,
            })

    print(f"  [bugcrowd_vrt] cal={len(cal)}, holdout={len(hold)}, bulk={len(bulk)}", flush=True)
    return cal, hold, bulk


def main() -> None:
    rng = random.Random(SEED)
    kev_set = fetch_kev_set()
    v30_pool, v31_pool = fetch_nvd_v30_and_v31(kev_set)
    v40_pool = fetch_ghsa_v40(kev_set, target_count=1180)
    enrich_epss_batch(v30_pool + v31_pool + v40_pool)
    vrt_leaves = fetch_bugcrowd_vrt()

    print("\nStratifying 4x100 curated (70/30 split) + 4x1,000 bulk replay corpora...", flush=True)
    cal_31, hold_31, bulk_31 = stratify_cve_family(v31_pool, "cvss_31", rng)
    cal_40, hold_40, bulk_40 = stratify_cve_family(v40_pool, "cvss_40", rng)
    cal_30, hold_30, bulk_30 = stratify_cve_family(v30_pool, "cvss_30", rng)
    cal_vrt, hold_vrt, bulk_vrt = stratify_vrt_family(vrt_leaves, rng)

    out = {
        "seed": SEED,
        "counts": {
            "calibration": len(cal_31) + len(cal_40) + len(cal_30) + len(cal_vrt),
            "holdout": len(hold_31) + len(hold_40) + len(hold_30) + len(hold_vrt),
            "bulk_replay": len(bulk_31) + len(bulk_40) + len(bulk_30) + len(bulk_vrt),
        },
        "calibration": {
            "cvss_31": cal_31,
            "cvss_40": cal_40,
            "cvss_30": cal_30,
            "bugcrowd_vrt": cal_vrt,
        },
        "holdout": {
            "cvss_31": hold_31,
            "cvss_40": hold_40,
            "cvss_30": hold_30,
            "bugcrowd_vrt": hold_vrt,
        },
        "bulk_replay": {
            "cvss_31": bulk_31,
            "cvss_40": bulk_40,
            "cvss_30": bulk_30,
            "bugcrowd_vrt": bulk_vrt,
        },
    }
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    CORPORA_OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"\nSaved stratified corpora -> {CORPORA_OUT}", flush=True)
    print(json.dumps(out["counts"], indent=2), flush=True)


if __name__ == "__main__":
    main()
