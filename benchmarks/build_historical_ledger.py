#!/usr/bin/env python3
"""All-Time (1999–2026) Historical CVE + Exhaustive Bugcrowd VRT Pre-Scorer & D1 FTS5 SQL Builder.

Downloads and caches all NIST NVD v2.0 yearly feeds from `2002` (covering 1988–2002) through `2026`,
merges OSV/GitHub Reviewed CVSS v4.0 advisories, FIRST.org 434k+ EPSS scores, CISA 1,867 KEVs, and
all 254 official Bugcrowd VRT leaf classes, then scores EVERY record across two reference postures:
  1. Standard Internet Production CI Service (`MT:4`, tau_D = 4h)
  2. Federal High-Value Asset / Legacy Monolith (`MT:2`, tau_D = 10d)

Outputs:
  - `benchmarks/results/all_time_1999_2026_ledger_summary.json` (committed empirical ledger summary)
  - Optional `--sql-out <path>` ready for Cloudflare D1 `/import` (with `historical_ledger` + `historical_fts`).
"""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
import gzip
import hashlib
import json
import multiprocessing as mp
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple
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
from delta_t.repo_intel import RepoTelemetry, collect_repo_telemetry  # noqa: E402
from run_benchmark import _build_fixture_repos  # noqa: E402

FEED_CACHE = Path.home() / ".cache" / "delta-t" / "census_feeds"
RESULTS_DIR = Path(__file__).resolve().parent / "results"
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X) delta-t-alltime-ledger/0.3.0"
_CWE_RE = re.compile(r"^CWE-(\d+)$")

ALL_NVD_YEARS = list(range(2002, 2027))  # 2002 feed contains 1988..2002 CVEs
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

# Curated Hall of Infamy (1999–2026) — iconic real-world vulnerabilities & breaches
HALL_OF_INFAMY: Dict[str, str] = {
    "CVE-1999-0001": "Teardrop — TCP/IP Fragment Overlap DoS (CVE Genesis Era)",
    "CVE-2001-0500": "Code Red Worm — Microsoft IIS Index Server .ida Buffer Overflow",
    "CVE-2003-0352": "Blaster Worm — Windows RPC DCOM Interface Buffer Overflow",
    "CVE-2003-0533": "Sasser Worm — Windows LSASS Stack Buffer Overflow",
    "CVE-2008-4250": "Conficker / Stuxnet (MS08-067) — Windows Server Service RPC RCE",
    "CVE-2010-2568": "Stuxnet LNK — Windows Shell Shortcut Automatic Code Execution",
    "CVE-2012-0158": "MS12-020 / Office MSCOMCTL.OCX ActiveX APT RCE",
    "CVE-2014-0160": "Heartbleed — OpenSSL TLS Heartbeat Private Key & Memory Disclosure",
    "CVE-2014-6271": "Shellshock — GNU Bash Environment Variable OS Command Injection",
    "CVE-2015-1635": "MS15-034 — Windows HTTP.sys Integer Overflow RCE",
    "CVE-2016-5195": "Dirty COW — Linux Kernel Copy-on-Write Race Privilege Escalation",
    "CVE-2017-0144": "EternalBlue (MS17-010) — Windows SMBv1 WannaCry / NotPetya Worm RCE",
    "CVE-2017-5638": "Equifax Breach — Apache Struts2 Jakarta Multipart OGNL RCE",
    "CVE-2017-11882": "Microsoft Office Equation Editor Stack Memory Corruption RCE",
    "CVE-2018-13379": "Fortinet FortiOS SSL VPN Path Traversal Credential Leak",
    "CVE-2019-0708": "BlueKeep — Windows Remote Desktop Services (RDP) Pre-Auth RCE",
    "CVE-2019-11510": "Pulse Connect Secure Pre-Auth Arbitrary File Disclosure",
    "CVE-2019-19781": "Citrix ADC / NetScaler Directory Traversal RCE",
    "CVE-2020-0601": "CurveBall — Windows CryptoAPI Elliptic Curve Certificate Spoofing",
    "CVE-2020-1472": "Zerologon — Windows Netlogon AES-CFB8 Domain Controller Takeover",
    "CVE-2020-5902": "F5 BIG-IP TMUI Traffic Management RCE",
    "CVE-2021-26855": "ProxyLogon — Microsoft Exchange Server Pre-Auth SSRF to RCE",
    "CVE-2021-34527": "PrintNightmare — Windows Print Spooler Remote Code Execution",
    "CVE-2021-40444": "Microsoft MSHTML Browser Engine ActiveX RCE",
    "CVE-2021-41773": "Apache HTTP Server 2.4.49 Path Traversal & CGI RCE",
    "CVE-2021-44228": "Log4Shell — Apache Log4j2 JNDI Lookup Unauthenticated RCE",
    "CVE-2022-0847": "Dirty Pipe — Linux Kernel Arbitrary Read-Only File Overwrite",
    "CVE-2022-22965": "Spring4Shell — Spring MVC ClassLoader Data-Binding RCE",
    "CVE-2022-26134": "Atlassian Confluence Server/Data Center OGNL Injection RCE",
    "CVE-2022-30190": "Follina — Microsoft Windows Support Diagnostic Tool (MSDT) RCE",
    "CVE-2023-20198": "Cisco IOS XE Web UI Privilege-15 Authentication Bypass",
    "CVE-2023-23397": "Microsoft Outlook Zero-Click Extended MAPI NTLM Relay",
    "CVE-2023-27997": "XORtigate — Fortinet FortiOS SSL VPN Pre-Auth Heap Overflow",
    "CVE-2023-34362": "MOVEit Transfer — Unauthenticated SQL Injection Mass Ransomware Breach",
    "CVE-2023-44487": "HTTP/2 Rapid Reset — Multiplexed Stream Cancellation DDoS",
    "CVE-2023-46805": "Ivanti Connect Secure / Policy Secure Authentication Bypass",
    "CVE-2023-4966": "CitrixBleed — NetScaler ADC/Gateway Session Token Memory Disclosure",
    "CVE-2024-3094": "XZ Utils Backdoor — liblzma Supply-Chain sshd Pre-Auth RCE",
    "CVE-2024-3400": "Palo Alto PAN-OS GlobalProtect Telemetry Command Injection",
    "CVE-2024-4577": "PHP-CGI Windows Best-Fit Unicode Argument Injection RCE",
    "CVE-2024-6387": "regreSSHion — OpenSSH sshd Signal Handler Race Condition RCE",
    "CVE-2025-0282": "Ivanti Connect Secure Pre-Auth Stack Buffer Overflow RCE",
    "CVE-2025-29927": "Next.js Middleware x-middleware-subrequest Authorization Bypass",
}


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


def fetch_all_time_feeds() -> Dict[str, Path]:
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
    }
    for yr in ALL_NVD_YEARS:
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
    t0 = time.perf_counter()
    print(f"[1/4] Fetching / verifying {len(tasks)} all-time (1999–2026) archives in {FEED_CACHE}...", flush=True)
    with ThreadPoolExecutor(max_workers=5) as pool:
        futs = {pool.submit(_download_bytes, url, dest): key for key, (url, dest) in tasks.items()}
        done_n = 0
        for fut in as_completed(futs):
            k = futs[fut]
            p = fut.result()
            paths[k] = p
            done_n += 1
            if done_n % 6 == 0 or done_n == len(tasks):
                print(f"  ... [{done_n}/{len(tasks)}] ready ({p.name}, {p.stat().st_size / 1e6:.2f} MB)", flush=True)
    print(f"  -> All 1999–2026 archives ready in {time.perf_counter() - t0:.1f}s.", flush=True)
    return paths


def index_all_time_entries(paths: Dict[str, Path]) -> List[Dict[str, Any]]:
    t0 = time.perf_counter()
    print("[2/4] Indexing 1999–2026 NVD + OSV CVSS v4.0 + EPSS + KEV + Bugcrowd VRT...", flush=True)

    epss_map: Dict[str, Tuple[float, float]] = {}
    with gzip.open(paths["epss"], "rt", encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("CVE-"):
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
                "ransomware": (v.get("knownRansomwareCampaignUse") or "Unknown") == "Known",
                "cwe": next((c for c in (v.get("cwes") or []) if _CWE_RE.match(str(c))), None),
                "title": f"{v.get('vendorProject','')} {v.get('product','')} — {v.get('vulnerabilityName','')}".strip(" —"),
            }

    entries: Dict[str, Dict[str, Any]] = {}

    # 1. All 1988–2026 NVD yearly feeds (2002..2026)
    for yr in ALL_NVD_YEARS:
        with gzip.open(paths[f"nvd_{yr}"], "rt", encoding="utf-8") as fh:
            doc = json.load(fh)
        yr_count = 0
        for item in doc.get("vulnerabilities") or []:
            cve = item.get("cve") or {}
            cid = cve.get("id") or ""
            if not cid.startswith("CVE-"):
                continue
            status = (cve.get("vulnStatus") or "").lower()
            if "rejected" in status:
                continue

            metrics = cve.get("metrics") or {}
            chosen_ver = None
            chosen_vec = None
            family = None
            for mkey, ver, fam in (
                ("cvssMetricV40", "4.0", "cvss_40"),
                ("cvssMetricV31", "3.1", "cvss_31"),
                ("cvssMetricV30", "3.0", "cvss_30"),
            ):
                arr = metrics.get(mkey) or []
                if arr:
                    best_m = next((x for x in arr if x.get("type") == "Primary"), arr[0])
                    vstr = ((best_m.get("cvssData") or {}).get("vectorString") or "").strip()
                    if vstr:
                        chosen_ver = ver
                        chosen_vec = vstr if vstr.startswith("CVSS:") else f"CVSS:{ver}/{vstr}"
                        family = fam
                        break

            # Historical 1999–2016 CVSS v2.0 -> score honestly via numeric CBS:<v2_base_score>
            if not chosen_vec:
                v2_arr = metrics.get("cvssMetricV2") or []
                if v2_arr:
                    best_v2 = next((x for x in v2_arr if x.get("type") == "Primary"), v2_arr[0])
                    bs2 = (best_v2.get("cvssData") or {}).get("baseScore")
                    if bs2 is not None:
                        chosen_ver = "2.0->CBS"
                        chosen_vec = str(bs2)
                        family = "cbs_v2"

            if not chosen_vec or not family or not chosen_ver:
                continue

            cwes: List[str] = []
            for w in cve.get("weaknesses") or []:
                for d in w.get("description") or []:
                    val = (d.get("value") or "").strip()
                    if _CWE_RE.match(val) and val not in cwes:
                        cwes.append(val)
            kev_info = kev_map.get(cid)
            if not cwes and kev_info and kev_info.get("cwe"):
                cwes = [kev_info["cwe"]]
            cwe_primary = cwes[0] if cwes else "CWE-1035"
            cwe_input = ",".join(cwes[:3]) if cwes else "CWE-1035"

            desc_en = ""
            for d in cve.get("descriptions") or []:
                if d.get("lang") == "en" and d.get("value"):
                    desc_en = " ".join(str(d["value"]).split())[:220]
                    break

            refs = cve.get("references") or []
            has_poc = any(
                "Exploit" in (r.get("tags") or []) or _is_poc_ref_url(r.get("url") or "")
                for r in refs
            )
            epss_val, epss_pct = epss_map.get(cid, (0.0004, 0.10))
            try:
                cve_year = int(cid.split("-")[1])
            except (IndexError, ValueError):
                cve_year = yr

            title = HALL_OF_INFAMY.get(cid) or (kev_info["title"] if kev_info and kev_info.get("title") else "")
            if not title:
                title = desc_en[:92] + ("…" if len(desc_en) > 92 else "") if desc_en else cid

            entries[cid] = {
                "entry_id": cid,
                "year": cve_year,
                "family": family,
                "cwe_primary": cwe_primary,
                "cwe_input": cwe_input,
                "cvss_version": chosen_ver,
                "cvss_input": chosen_vec,
                "epss": epss_val,
                "epss_pct": epss_pct,
                "in_kev": kev_info is not None,
                "ransomware": bool(kev_info and kev_info["ransomware"]),
                "has_poc": has_poc,
                "title": title[:140],
                "summary": desc_en or title[:200],
            }
            yr_count += 1
        if yr in (2002, 2008, 2014, 2017, 2021, 2024, 2026):
            print(f"  ... NVD {yr}: {yr_count:,} scored entries indexed (cumulative: {len(entries):,})", flush=True)

    # 2. Upgrade CVEs with OSV / GitHub Reviewed CVSS v4.0 vectors (+ add standalone GHSA v4.0 entries)
    osv_upgrades = 0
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
                v4_vec = None
                for s in adv.get("severity") or []:
                    if (s.get("type") or "").upper() == "CVSS_V4" and str(s.get("score") or "").startswith("CVSS:4.0/"):
                        v4_vec = str(s["score"]).strip()
                        break
                if not v4_vec:
                    continue
                aid = adv.get("id") or ""
                aliases = adv.get("aliases") or []
                cve_id = next((a for a in ([aid] + aliases) if isinstance(a, str) and a.startswith("CVE-")), None)
                target_id = cve_id or aid
                if not target_id:
                    continue
                if target_id in entries and entries[target_id]["family"] != "cvss_40":
                    entries[target_id]["family"] = "cvss_40"
                    entries[target_id]["cvss_version"] = "4.0"
                    entries[target_id]["cvss_input"] = v4_vec
                    osv_upgrades += 1
                elif target_id not in entries:
                    db_spec = adv.get("database_specific") or {}
                    cwes = [c for c in (db_spec.get("cwe_ids") or []) if isinstance(c, str) and _CWE_RE.match(c)]
                    cwe_p = cwes[0] if cwes else "CWE-1035"
                    summ = " ".join(str(adv.get("summary") or adv.get("details") or target_id).split())[:220]
                    pub = (adv.get("published") or "")[:4]
                    epss_val, epss_pct = epss_map.get(cve_id or "", (0.0005, 0.12))
                    kev_info = kev_map.get(cve_id or "")
                    entries[target_id] = {
                        "entry_id": target_id,
                        "year": int(pub) if pub.isdigit() else 2024,
                        "family": "cvss_40",
                        "cwe_primary": cwe_p,
                        "cwe_input": ",".join(cwes[:3]) if cwes else "CWE-1035",
                        "cvss_version": "4.0",
                        "cvss_input": v4_vec,
                        "epss": epss_val,
                        "epss_pct": epss_pct,
                        "in_kev": kev_info is not None,
                        "ransomware": bool(kev_info and kev_info["ransomware"]),
                        "has_poc": False,
                        "title": (HALL_OF_INFAMY.get(target_id) or summ[:110])[:140],
                        "summary": summ,
                    }
                    osv_upgrades += 1

    # 3. All 254 Official Bugcrowd VRT CWE-mapped classes
    vrt_doc = json.loads(paths["vrt_tax"].read_text(encoding="utf-8"))
    cwe_doc = json.loads(paths["vrt_cwe"].read_text(encoding="utf-8"))
    v3_doc = json.loads(paths["vrt_v3"].read_text(encoding="utf-8"))

    def flatten_map(nodes: List[Dict[str, Any]], key: str, prefix: str = "", inh: Any = None, out: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if out is None:
            out = {}
        for n in nodes:
            p = f"{prefix}.{n['id']}" if prefix else n["id"]
            val = n.get(key) or inh
            if val:
                out[p] = val
            if n.get("children"):
                flatten_map(n["children"], key, p, val, out)
        return out

    cwe_map = flatten_map(cwe_doc["content"], "cwe")
    v3_map = flatten_map(v3_doc["content"], "cvss_v3")
    p_def = {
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

    vrt_added = 0

    def walk_vrt(nodes: List[Dict[str, Any]], prefix: str = "", name_prefix: str = "", inh_prio: Optional[int] = None) -> None:
        nonlocal vrt_added
        for n in nodes:
            path = f"{prefix}.{n['id']}" if prefix else n["id"]
            fname = f"{name_prefix} › {n['name']}" if name_prefix else n["name"]
            prio = n.get("priority") if n.get("priority") is not None else inh_prio
            if n.get("children"):
                walk_vrt(n["children"], path, fname, prio)
            elif prio in (1, 2, 3, 4, 5):
                cwes = [c for c in (lookup_prefix(cwe_map, path) or []) if isinstance(c, str) and _CWE_RE.match(c)]
                if not cwes:
                    continue
                raw_v3 = lookup_prefix(v3_map, path) or p_def[prio]
                if not raw_v3.startswith("CVSS:"):
                    raw_v3 = f"CVSS:3.1/{raw_v3}"
                vid = f"VRT:P{prio}:{path}"
                entries[vid] = {
                    "entry_id": vid,
                    "year": 2026,
                    "family": "bugcrowd_vrt",
                    "cwe_primary": cwes[0],
                    "cwe_input": cwes[0],
                    "cvss_version": f"VRT-P{prio}",
                    "cvss_input": raw_v3,
                    "epss": {1: 0.15, 2: 0.04, 3: 0.008, 4: 0.002, 5: 0.0005}[prio],
                    "epss_pct": {1: 0.96, 2: 0.88, 3: 0.72, 4: 0.45, 5: 0.15}[prio],
                    "in_kev": False,
                    "ransomware": False,
                    "has_poc": prio == 1,
                    "title": f"Bugcrowd VRT P{prio}: {fname}"[:140],
                    "summary": f"Official Bugcrowd Vulnerability Rating Taxonomy {vid} ({fname}), mapped to {cwes[0]}.",
                }
                vrt_added += 1

    walk_vrt(vrt_doc["content"])
    out_list = list(entries.values())
    print(
        f"  -> Indexed {len(out_list):,} total all-time ledger entries "
        f"(OSV v4.0 upgrades/adds={osv_upgrades:,}, Bugcrowd VRT={vrt_added:,}) in {time.perf_counter() - t0:.1f}s.",
        flush=True,
    )
    return out_list


_W_TEL_PROD: Optional[RepoTelemetry] = None
_W_TEL_HVA: Optional[RepoTelemetry] = None


def _init_ledger_worker(tel_prod: RepoTelemetry, tel_hva: RepoTelemetry) -> None:
    global _W_TEL_PROD, _W_TEL_HVA
    _W_TEL_PROD = tel_prod
    _W_TEL_HVA = tel_hva


def _score_ledger_chunk(chunk: List[Dict[str, Any]]) -> Tuple[List[Tuple[Any, ...]], Counter[str]]:
    assert _W_TEL_PROD is not None and _W_TEL_HVA is not None
    rows: List[Tuple[Any, ...]] = []
    stats: Counter[str] = Counter()

    for e in chunk:
        try:
            r_prod = assess_vulnerability(
                repo_target="reference/internet-prod-mt4",
                precollected_repo=_W_TEL_PROD,
                cwe=e["cwe_input"],
                cvss=e["cvss_input"],
                epss=e["epss"],
                epss_percentile=e["epss_pct"],
                in_kev=e["in_kev"],
                kev_ransomware=e["ransomware"],
                has_poc=e["has_poc"],
                exposure="internet",
                mission_tier="prod",
                data_sensitivity="regulated",
                offline=True,
                use_cache=False,
            )
            r_hva = assess_vulnerability(
                repo_target="reference/federal-hva-legacy-mt2",
                precollected_repo=_W_TEL_HVA,
                cwe=e["cwe_input"],
                cvss=e["cvss_input"],
                epss=e["epss"],
                epss_percentile=e["epss_pct"],
                in_kev=e["in_kev"],
                kev_ransomware=e["ransomware"],
                has_poc=e["has_poc"],
                exposure="internet",
                mission_tier="hvasset",
                data_sensitivity="secrets-pii",
                offline=True,
                use_cache=False,
            )
        except ValueError:
            stats["skipped_invalid_vector"] += 1
            continue

        cv_p = r_prod.carver_v
        cv_h = r_hva.carver_v
        assert cv_p.ooda is not None and cv_h.ooda is not None
        bs = round(r_prod.cvss.base_score, 1)
        canon_vec = r_prod.cvss.canonical_vector or f"CBS:{bs:.1f}"
        short_vec = cv_p.vector_string.replace("CARVER-V:1.0/", "")

        eid = e["entry_id"]
        if eid in HALL_OF_INFAMY:
            tag = "infamy"
        elif e["family"] == "bugcrowd_vrt":
            tag = "vrt"
        elif bs < 7.0 and (cv_p.ssvc_decision in ("ACT", "ATTEND") or (e["in_kev"] and cv_h.ssvc_decision in ("ACT", "ATTEND"))):
            tag = "silent_killer"
        elif bs >= 9.0 and not e["in_kev"] and not e["has_poc"] and e["epss"] < 0.005 and cv_p.ssvc_decision == "TRACK":
            tag = "paper_tiger"
        elif e["ransomware"]:
            tag = "kev_ransomware"
        elif e["in_kev"]:
            tag = "kev"
        else:
            tag = "standard"

        stats["scored"] += 1
        stats[f"fam_{e['family']}"] += 1
        stats[f"tag_{tag}"] += 1
        stats[f"ssvc_prod_{cv_p.ssvc_decision}"] += 1

        rows.append((
            eid,
            int(e["year"]),
            e["family"],
            e["cwe_primary"],
            e["cvss_version"],
            bs,
            canon_vec,
            round(float(e["epss"]), 5),
            1 if e["in_kev"] else 0,
            1 if e["ransomware"] else 0,
            1 if e["has_poc"] else 0,
            int(cv_p.raw_total),
            short_vec,
            cv_p.ssvc_decision,
            cv_p.ooda.status,
            round(float(cv_p.ooda.delta_t_minutes), 1),
            cv_p.ooda.delta_t_human,
            round(float(cv_p.ooda.rho), 3),
            int(cv_h.raw_total),
            cv_h.ssvc_decision,
            cv_h.ooda.status,
            cv_h.ooda.delta_t_human,
            tag,
            e["title"],
            e["summary"],
        ))
    return rows, stats


def _sql_q(val: Any) -> str:
    if val is None:
        return "NULL"
    if isinstance(val, (int, float)):
        return str(val)
    s = str(val).replace("'", "''").replace("\x00", "")
    return f"'{s}'"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=max(2, os.cpu_count() or 4))
    ap.add_argument("--summary-out", type=str, default=str(RESULTS_DIR / "all_time_1999_2026_ledger_summary.json"))
    ap.add_argument("--sql-out", type=str, default="")
    args = ap.parse_args()

    paths = fetch_all_time_feeds()
    entries = index_all_time_entries(paths)

    with tempfile.TemporaryDirectory(prefix="delta_t_ledger_fix_") as tmp:
        fpaths = _build_fixture_repos(Path(tmp))
        tel_prod = collect_repo_telemetry(fpaths["MT4_CI_SERVICE"], offline=True, use_cache=False)
        tel_hva = collect_repo_telemetry(fpaths["MT2_LEGACY_MONOLITH"], offline=True, use_cache=False)

    print(f"[3/4] Pre-scoring {len(entries):,} all-time entries across 2 postures ({len(entries)*2:,} assessments, {args.workers} workers)...", flush=True)
    t_eval = time.perf_counter()
    chunk_size = 3500
    chunks = [entries[i : i + chunk_size] for i in range(0, len(entries), chunk_size)]

    all_rows: List[Tuple[Any, ...]] = []
    agg_stats: Counter[str] = Counter()
    ctx = mp.get_context("fork") if "fork" in mp.get_all_start_methods() else mp.get_context("spawn")
    with ctx.Pool(processes=args.workers, initializer=_init_ledger_worker, initargs=(tel_prod, tel_hva)) as pool:
        for r_chunk, st in pool.imap_unordered(_score_ledger_chunk, chunks):
            all_rows.extend(r_chunk)
            agg_stats.update(st)

    eval_sec = time.perf_counter() - t_eval
    total_evals = len(all_rows) * 2
    print(
        f"  -> Scored {len(all_rows):,} ledger rows ({total_evals:,} dual-posture assessments) "
        f"in {eval_sec:.2f}s ({total_evals / max(0.001, eval_sec):,.0f} assessments/sec)!",
        flush=True,
    )

    all_rows.sort(key=lambda r: (r[1], r[0]))  # deterministic chronological order

    summary = {
        "ledger_name": "delta_t_all_time_1999_2026_historical_ledger",
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "total_ledger_entries": len(all_rows),
        "total_dual_posture_assessments": total_evals,
        "eval_seconds": round(eval_sec, 2),
        "throughput_assessments_per_sec": round(total_evals / max(0.001, eval_sec), 1),
        "counts_by_family": {
            "cvss_40": agg_stats["fam_cvss_40"],
            "cvss_31": agg_stats["fam_cvss_31"],
            "cvss_30": agg_stats["fam_cvss_30"],
            "cbs_v2_historical": agg_stats["fam_cbs_v2"],
            "bugcrowd_vrt": agg_stats["fam_bugcrowd_vrt"],
        },
        "counts_by_proof_tag": {
            "hall_of_infamy": agg_stats["tag_infamy"],
            "silent_killers_cvss_lt_7_exploited": agg_stats["tag_silent_killer"],
            "paper_tigers_cvss_ge_9_low_epss_track": agg_stats["tag_paper_tiger"],
            "kev_ransomware": agg_stats["tag_kev_ransomware"],
            "kev_other": agg_stats["tag_kev"],
            "bugcrowd_vrt": agg_stats["tag_vrt"],
            "standard": agg_stats["tag_standard"],
        },
        "ssvc_prod_distribution": {
            "ACT": agg_stats["ssvc_prod_ACT"],
            "ATTEND": agg_stats["ssvc_prod_ATTEND"],
            "TRACK*": agg_stats["ssvc_prod_TRACK*"],
            "TRACK": agg_stats["ssvc_prod_TRACK"],
        },
    }
    sum_path = Path(args.summary_out)
    sum_path.parent.mkdir(parents=True, exist_ok=True)
    sum_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"  -> Wrote summary -> {sum_path}", flush=True)
    print(json.dumps(summary, indent=2), flush=True)

    if args.sql_out:
        print(f"[4/4] Building Cloudflare D1 SQL + FTS5 full-text index dump -> {args.sql_out}...", flush=True)
        t_sql = time.perf_counter()
        sql_path = Path(args.sql_out)
        sql_path.parent.mkdir(parents=True, exist_ok=True)
        cols = (
            "(entry_id,year,family,cwe,cvss_version,cvss_base,cvss_vector,epss,in_kev,ransomware,has_poc,"
            "carver_prod,vector_prod,ssvc_prod,ooda_prod,dt_prod_min,dt_prod_human,rho_prod,"
            "carver_hva,ssvc_hva,ooda_hva,dt_hva_human,ledger_tag,title,summary)"
        )
        with sql_path.open("w", encoding="utf-8") as fh:
            fh.write("DROP TABLE IF EXISTS historical_fts;\n")
            fh.write("DROP TABLE IF EXISTS historical_ledger;\n")
            fh.write(
                "CREATE TABLE historical_ledger ("
                "rowid INTEGER PRIMARY KEY AUTOINCREMENT,"
                "entry_id TEXT NOT NULL UNIQUE,"
                "year INTEGER NOT NULL,"
                "family TEXT NOT NULL,"
                "cwe TEXT NOT NULL,"
                "cvss_version TEXT NOT NULL,"
                "cvss_base REAL NOT NULL,"
                "cvss_vector TEXT NOT NULL,"
                "epss REAL NOT NULL,"
                "in_kev INTEGER NOT NULL,"
                "ransomware INTEGER NOT NULL,"
                "has_poc INTEGER NOT NULL,"
                "carver_prod INTEGER NOT NULL,"
                "vector_prod TEXT NOT NULL,"
                "ssvc_prod TEXT NOT NULL,"
                "ooda_prod TEXT NOT NULL,"
                "dt_prod_min REAL NOT NULL,"
                "dt_prod_human TEXT NOT NULL,"
                "rho_prod REAL NOT NULL,"
                "carver_hva INTEGER NOT NULL,"
                "ssvc_hva TEXT NOT NULL,"
                "ooda_hva TEXT NOT NULL,"
                "dt_hva_human TEXT NOT NULL,"
                "ledger_tag TEXT NOT NULL,"
                "title TEXT NOT NULL,"
                "summary TEXT NOT NULL);\n"
            )
            batch_sz = 120
            for i in range(0, len(all_rows), batch_sz):
                vals = ",".join("(" + ",".join(_sql_q(v) for v in row) + ")" for row in all_rows[i : i + batch_sz])
                fh.write(f"INSERT INTO historical_ledger {cols} VALUES {vals};\n")

            fh.write("CREATE INDEX idx_ledger_tag_score ON historical_ledger(ledger_tag, carver_prod DESC, epss DESC);\n")
            fh.write("CREATE INDEX idx_ledger_year ON historical_ledger(year DESC, carver_prod DESC);\n")
            fh.write("CREATE INDEX idx_ledger_family ON historical_ledger(family, carver_prod DESC);\n")
            fh.write("CREATE INDEX idx_ledger_ssvc ON historical_ledger(ssvc_prod, carver_prod DESC);\n")
            fh.write("CREATE INDEX idx_ledger_cwe ON historical_ledger(cwe, carver_prod DESC);\n")
            fh.write("CREATE INDEX idx_ledger_cvss ON historical_ledger(cvss_base DESC);\n")
            fh.write(
                "CREATE VIRTUAL TABLE historical_fts USING fts5("
                "entry_id, title, summary, cwe, ledger_tag, "
                "content='historical_ledger', content_rowid='rowid');\n"
            )
            fh.write("INSERT INTO historical_fts(historical_fts) VALUES('rebuild');\n")

        raw = sql_path.read_bytes()
        md5_hex = hashlib.md5(raw).hexdigest()
        print(
            f"  -> Built {sql_path.name} ({len(raw)/1e6:.2f} MB) in {time.perf_counter() - t_sql:.1f}s | MD5_ETAG={md5_hex}",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
