"""Live & offline-capable vulnerability intelligence enrichment (zero dependencies).

Supports:
- NIST NVD API v2.0 (--cve)
- GitHub Advisory Database REST API (--ghsa and CVE->GHSA lookup)
- FIRST.org EPSS API (live 30-day exploitation probability + percentile)
- CISA Known Exploited Vulnerabilities (KEV) catalog (live cached or offline --kev-file)
- Package registry download velocity (PyPI, npm, crates.io)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from ._version import __version__

_DEFAULT_CACHE_DIR = Path.home() / ".cache" / "delta-t"
_NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_EPSS_URL = "https://api.first.org/data/v1/epss"
_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_GH_API_URL = "https://api.github.com"

_POC_URL_EXCLUDE_RE = re.compile(
    r"(known[-_]?exploited[-_]?vulnerabilities|not[-_]?exploit(?:able)?|unexploit(?:able|ed)?|\bepoch\b)",
    re.I,
)
_POC_URL_PATTERNS = re.compile(
    r"(exploit-db\.com|packetstormsecurity|metasploit|projectdiscovery/nuclei-templates|"
    r"(?:^|[/\-_.?=&])(?:poc|exploit|exploits)(?:$|[/\-_.?=&]))",
    re.I,
)


def _is_poc_url(url: str) -> bool:
    if not url:
        return False
    if _POC_URL_EXCLUDE_RE.search(url):
        return False
    return bool(_POC_URL_PATTERNS.search(url))


@dataclass
class RegistryTelemetry:
    ecosystem: str           # "pypi", "npm", "cargo"
    package_name: str
    downloads_30d: int
    total_downloads: Optional[int] = None
    source: str = ""


@dataclass
class AdvisoryIntel:
    cve_id: Optional[str] = None
    ghsa_id: Optional[str] = None
    summary: Optional[str] = None
    cvss_vector: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_version: Optional[str] = None
    cvss_source: Optional[str] = None
    cwes: List[str] = field(default_factory=list)
    epss: Optional[float] = None
    epss_percentile: Optional[float] = None
    epss_date: Optional[str] = None
    in_kev: bool = False
    kev_date_added: Optional[str] = None
    kev_due_date: Optional[str] = None
    kev_ransomware: Optional[str] = None
    poc_references: List[str] = field(default_factory=list)
    affected_packages: List[Tuple[str, str]] = field(default_factory=list)
    sources_consulted: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    @property
    def has_poc_reference(self) -> bool:
        return bool(self.poc_references)


def _cache_dir() -> Path:
    custom = os.environ.get("DELTA_T_CACHE_DIR")
    return Path(custom).expanduser() if custom else _DEFAULT_CACHE_DIR


def _cache_path(key: str) -> Path:
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]
    safe_prefix = re.sub(r"[^A-Za-z0-9_.-]+", "_", key)[:40].strip("_")
    return _cache_dir() / f"{safe_prefix}_{digest}.json"


def _read_cache(key: str, ttl_seconds: int, allow_stale: bool = False) -> Optional[Any]:
    path = _cache_path(key)
    if not path.is_file():
        return None
    try:
        age = time.time() - path.stat().st_mtime
        if not allow_stale and age > ttl_seconds:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _write_cache(key: str, payload: Any) -> None:
    path = _cache_path(key)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload), encoding="utf-8")
    except OSError:
        pass


def _http_get_json(
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    cache_key: Optional[str] = None,
    ttl_seconds: int = 3600,
    offline: bool = False,
    use_cache: bool = True,
    timeout: int = 8,
) -> Optional[Any]:
    if cache_key and use_cache:
        cached = _read_cache(cache_key, ttl_seconds, allow_stale=offline)
        if cached is not None:
            return cached

    if offline:
        return None

    req_headers = {"User-Agent": f"delta-t/{__version__} (+https://github.com/ThatRetiredDude/delta-t)"}
    if headers:
        req_headers.update(headers)

    req = urllib.request.Request(url, headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if cache_key and use_cache:
                _write_cache(cache_key, data)
            return data
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def _gh_api_get(
    endpoint: str,
    *,
    token: Optional[str] = None,
    cache_key: Optional[str] = None,
    ttl_seconds: int = 3600,
    offline: bool = False,
    use_cache: bool = True,
) -> Optional[Any]:
    if cache_key and use_cache:
        cached = _read_cache(cache_key, ttl_seconds, allow_stale=offline)
        if cached is not None:
            return cached
    if offline:
        return None

    url = f"{_GH_API_URL}/{endpoint.lstrip('/')}"
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": f"delta-t/{__version__}",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if cache_key and use_cache:
                _write_cache(cache_key, data)
            return data
    except urllib.error.HTTPError as err:
        if err.code in (401, 403, 404):
            try:
                proc = subprocess.run(
                    ["gh", "api", endpoint.lstrip("/")],
                    capture_output=True,
                    text=True,
                    timeout=6,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    data = json.loads(proc.stdout)
                    if cache_key and use_cache:
                        _write_cache(cache_key, data)
                    return data
            except (FileNotFoundError, subprocess.TimeoutExpired, json.JSONDecodeError):
                pass
        return None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def _normalize_ecosystem(raw: str) -> str:
    low = raw.strip().lower()
    mapping = {
        "pip": "pypi",
        "pypi": "pypi",
        "python": "pypi",
        "npm": "npm",
        "node": "npm",
        "cargo": "cargo",
        "rust": "cargo",
        "crates": "cargo",
        "crates.io": "cargo",
    }
    return mapping.get(low, low)


def _extract_ghsa_fields(adv: Dict[str, Any], intel: AdvisoryIntel) -> None:
    if not isinstance(adv, dict):
        return
    if adv.get("ghsa_id"):
        intel.ghsa_id = str(adv["ghsa_id"])
    if adv.get("cve_id") and not intel.cve_id:
        intel.cve_id = str(adv["cve_id"]).upper()
    if adv.get("summary") and not intel.summary:
        intel.summary = str(adv["summary"])

    # Prefer CVSS v4.0 over v3.x when available in GHSA cvss_severities
    cvss_sev = adv.get("cvss_severities") or {}
    cvss_v4 = cvss_sev.get("cvss_v4") if isinstance(cvss_sev, dict) else None
    cvss_v3 = cvss_sev.get("cvss_v3") if isinstance(cvss_sev, dict) else None
    legacy_cvss = adv.get("cvss") if isinstance(adv.get("cvss"), dict) else None

    candidates: List[Tuple[str, Optional[str], Optional[float]]] = []
    if isinstance(cvss_v4, dict) and cvss_v4.get("vector_string"):
        candidates.append(("4.0", cvss_v4.get("vector_string"), cvss_v4.get("score")))
    if isinstance(cvss_v3, dict) and cvss_v3.get("vector_string"):
        candidates.append(("3.1", cvss_v3.get("vector_string"), cvss_v3.get("score")))
    if isinstance(legacy_cvss, dict) and legacy_cvss.get("vector_string"):
        candidates.append(("3.1", legacy_cvss.get("vector_string"), legacy_cvss.get("score")))

    for ver, vec, sc in candidates:
        if vec and (intel.cvss_vector is None or (ver == "4.0" and intel.cvss_version != "4.0")):
            intel.cvss_vector = str(vec)
            intel.cvss_version = ver
            if sc is not None:
                try:
                    intel.cvss_score = float(sc)
                except (TypeError, ValueError):
                    pass
            intel.cvss_source = "github-advisory"
            break

    for cwe_obj in adv.get("cwes") or []:
        cid = cwe_obj.get("cwe_id") if isinstance(cwe_obj, dict) else str(cwe_obj)
        if cid and re.match(r"^CWE-\d+$", str(cid), re.I):
            norm = str(cid).upper()
            if norm not in intel.cwes:
                intel.cwes.append(norm)

    for vuln in adv.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        pkg = vuln.get("package") or {}
        if isinstance(pkg, dict) and pkg.get("ecosystem") and pkg.get("name"):
            pair = (_normalize_ecosystem(str(pkg["ecosystem"])), str(pkg["name"]))
            if pair not in intel.affected_packages:
                intel.affected_packages.append(pair)

    for ref in adv.get("references") or []:
        url = ref if isinstance(ref, str) else (ref.get("url") if isinstance(ref, dict) else "")
        if _is_poc_url(url) and url not in intel.poc_references:
            intel.poc_references.append(url)


def _extract_nvd_fields(payload: Dict[str, Any], intel: AdvisoryIntel) -> None:
    vulns = payload.get("vulnerabilities") or []
    if not vulns or not isinstance(vulns[0], dict):
        return
    cve = vulns[0].get("cve") or {}
    if not isinstance(cve, dict):
        return

    if cve.get("id") and not intel.cve_id:
        intel.cve_id = str(cve["id"]).upper()

    for desc in cve.get("descriptions") or []:
        if isinstance(desc, dict) and desc.get("lang") == "en" and desc.get("value"):
            if not intel.summary:
                intel.summary = str(desc["value"])[:280]
            break

    metrics = cve.get("metrics") or {}
    if isinstance(metrics, dict):
        for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
            entries = metrics.get(key) or []
            if not isinstance(entries, list) or not entries:
                continue
            # Prefer Primary metric over Secondary
            entries_sorted = sorted(
                [e for e in entries if isinstance(e, dict)],
                key=lambda e: 0 if e.get("type") == "Primary" else 1,
            )
            for entry in entries_sorted:
                data = entry.get("cvssData") or {}
                vec = data.get("vectorString")
                if vec:
                    # Prefer CVSS 4.0 over 3.x, or fill if unset
                    if intel.cvss_vector is None or (ver == "4.0" and intel.cvss_version != "4.0"):
                        intel.cvss_vector = str(vec)
                        intel.cvss_version = ver
                        if data.get("baseScore") is not None:
                            try:
                                intel.cvss_score = float(data["baseScore"])
                            except (TypeError, ValueError):
                                pass
                        intel.cvss_source = "nvd-v2"
                    break

    for weakness in cve.get("weaknesses") or []:
        if not isinstance(weakness, dict):
            continue
        for desc in weakness.get("description") or []:
            val = desc.get("value") if isinstance(desc, dict) else ""
            if val and re.match(r"^CWE-\d+$", str(val), re.I):
                norm = str(val).upper()
                if norm not in intel.cwes:
                    intel.cwes.append(norm)

    for ref in cve.get("references") or []:
        if not isinstance(ref, dict):
            continue
        url = str(ref.get("url") or "")
        tags = [str(t).lower() for t in (ref.get("tags") or [])]
        if ("exploit" in tags or _is_poc_url(url)) and url and not _POC_URL_EXCLUDE_RE.search(url) and url not in intel.poc_references:
            intel.poc_references.append(url)


def fetch_epss(
    cve_id: str,
    *,
    offline: bool = False,
    use_cache: bool = True,
) -> Optional[Tuple[float, Optional[float], Optional[str]]]:
    cve = cve_id.strip().upper()
    url = f"{_EPSS_URL}?cve={urllib.parse.quote(cve)}"
    data = _http_get_json(
        url,
        cache_key=f"epss_{cve}",
        ttl_seconds=6 * 3600,
        offline=offline,
        use_cache=use_cache,
    )
    if not isinstance(data, dict):
        return None
    rows = data.get("data") or []
    if not rows or not isinstance(rows[0], dict):
        return None
    row = rows[0]
    try:
        epss_val = float(row["epss"])
        pct = float(row["percentile"]) if row.get("percentile") is not None else None
        date_str = str(row.get("date")) if row.get("date") else None
        return epss_val, pct, date_str
    except (KeyError, TypeError, ValueError):
        return None


def fetch_epss_batch(
    cve_ids: List[str],
    *,
    offline: bool = False,
    use_cache: bool = True,
) -> Dict[str, Tuple[float, Optional[float], Optional[str]]]:
    """Fetch FIRST.org EPSS probabilities for many CVEs in chunked 100-CVE batch requests."""
    out: Dict[str, Tuple[float, Optional[float], Optional[str]]] = {}
    unique_cves: List[str] = []
    seen: set[str] = set()
    for raw in cve_ids:
        c = (raw or "").strip().upper()
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", c) and c not in seen:
            seen.add(c)
            unique_cves.append(c)

    missing: List[str] = []
    for c in unique_cves:
        if use_cache:
            cached = _read_cache(f"epss_{c}", 6 * 3600, allow_stale=offline)
            if isinstance(cached, dict) and cached.get("data"):
                row = cached["data"][0]
                try:
                    out[c] = (
                        float(row["epss"]),
                        float(row["percentile"]) if row.get("percentile") is not None else None,
                        str(row["date"]) if row.get("date") else None,
                    )
                    continue
                except (KeyError, TypeError, ValueError):
                    pass
        missing.append(c)

    if offline or not missing:
        return out

    for idx in range(0, len(missing), 100):
        chunk = missing[idx : idx + 100]
        url = f"{_EPSS_URL}?cve=" + ",".join(urllib.parse.quote(c) for c in chunk)
        payload = _http_get_json(url, cache_key=None, offline=False, use_cache=False, timeout=12)
        if not isinstance(payload, dict):
            continue
        for row in payload.get("data") or []:
            if not isinstance(row, dict) or not row.get("cve"):
                continue
            cid = str(row["cve"]).upper()
            try:
                val = float(row["epss"])
                pct = float(row["percentile"]) if row.get("percentile") is not None else None
                dt = str(row["date"]) if row.get("date") else None
                out[cid] = (val, pct, dt)
                if use_cache:
                    _write_cache(f"epss_{cid}", {"data": [row]})
            except (KeyError, TypeError, ValueError):
                continue
    return out


def load_kev_index(
    *,
    kev_file: Optional[str] = None,
    offline: bool = False,
    use_cache: bool = True,
) -> Dict[str, Dict[str, str]]:
    """Load the entire CISA KEV catalog once into an O(1) CVE -> metadata dict."""
    catalog: Optional[Dict[str, Any]] = None
    if kev_file:
        path = Path(kev_file).expanduser()
        if path.is_file():
            try:
                catalog = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                catalog = None
    else:
        catalog = _http_get_json(
            _KEV_URL,
            cache_key="cisa_kev_catalog",
            ttl_seconds=12 * 3600,
            offline=offline,
            use_cache=use_cache,
            timeout=10,
        )
    if not isinstance(catalog, dict):
        return {}
    index: Dict[str, Dict[str, str]] = {}
    for item in catalog.get("vulnerabilities") or []:
        if isinstance(item, dict) and item.get("cveID"):
            cid = str(item["cveID"]).upper()
            index[cid] = {
                "cveID": cid,
                "dateAdded": str(item.get("dateAdded") or ""),
                "dueDate": str(item.get("dueDate") or ""),
                "knownRansomwareCampaignUse": str(item.get("knownRansomwareCampaignUse") or "Unknown"),
            }
    return index


def check_cisa_kev(
    cve_id: str,
    *,
    kev_file: Optional[str] = None,
    offline: bool = False,
    use_cache: bool = True,
) -> Optional[Dict[str, str]]:
    """Return matching CISA KEV catalog record for cve_id, or None."""
    cve = cve_id.strip().upper()
    catalog: Optional[Dict[str, Any]] = None

    if kev_file:
        path = Path(kev_file).expanduser()
        if path.is_file():
            try:
                catalog = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                catalog = None
    else:
        catalog = _http_get_json(
            _KEV_URL,
            cache_key="cisa_kev_catalog",
            ttl_seconds=12 * 3600,
            offline=offline,
            use_cache=use_cache,
            timeout=10,
        )

    if not isinstance(catalog, dict):
        return None
    for item in catalog.get("vulnerabilities") or []:
        if isinstance(item, dict) and str(item.get("cveID", "")).upper() == cve:
            return {
                "cveID": cve,
                "dateAdded": str(item.get("dateAdded") or ""),
                "dueDate": str(item.get("dueDate") or ""),
                "knownRansomwareCampaignUse": str(item.get("knownRansomwareCampaignUse") or "Unknown"),
            }
    return None


def fetch_registry_downloads(
    ecosystem: str,
    package_name: str,
    *,
    offline: bool = False,
    use_cache: bool = True,
) -> Optional[RegistryTelemetry]:
    """Fetch 30-day package download velocity from PyPI, npm, or crates.io."""
    eco = _normalize_ecosystem(ecosystem)
    pkg = package_name.strip()
    if not pkg:
        return None

    if eco == "pypi":
        encoded = urllib.parse.quote(pkg.lower())
        data = _http_get_json(
            f"https://pypistats.org/api/packages/{encoded}/recent",
            cache_key=f"pypi_{pkg.lower()}",
            ttl_seconds=6 * 3600,
            offline=offline,
            use_cache=use_cache,
        )
        if isinstance(data, dict) and isinstance(data.get("data"), dict):
            dl = data["data"].get("last_month")
            if isinstance(dl, int):
                return RegistryTelemetry("pypi", pkg, dl, source="pypistats.org (30d)")
        return None

    if eco == "npm":
        encoded = urllib.parse.quote(pkg, safe="@/")
        data = _http_get_json(
            f"https://api.npmjs.org/downloads/point/last-month/{encoded}",
            cache_key=f"npm_{pkg}",
            ttl_seconds=6 * 3600,
            offline=offline,
            use_cache=use_cache,
        )
        if isinstance(data, dict) and isinstance(data.get("downloads"), int):
            return RegistryTelemetry("npm", pkg, data["downloads"], source="api.npmjs.org (30d)")
        return None

    if eco == "cargo":
        encoded = urllib.parse.quote(pkg)
        data = _http_get_json(
            f"https://crates.io/api/v1/crates/{encoded}",
            cache_key=f"cargo_{pkg}",
            ttl_seconds=6 * 3600,
            offline=offline,
            use_cache=use_cache,
        )
        if isinstance(data, dict) and isinstance(data.get("crate"), dict):
            crate = data["crate"]
            recent = crate.get("recent_downloads")
            total = crate.get("downloads")
            if isinstance(recent, int):
                # crates.io recent_downloads is 90d; normalize to 30d rate
                return RegistryTelemetry(
                    "cargo",
                    pkg,
                    max(0, recent // 3),
                    total_downloads=total if isinstance(total, int) else None,
                    source="crates.io (90d/3 normalized)",
                )
        return None

    return None


def enrich_advisory(
    *,
    cve: Optional[str] = None,
    ghsa: Optional[str] = None,
    github_token: Optional[str] = None,
    nvd_api_key: Optional[str] = None,
    kev_file: Optional[str] = None,
    intel_mirror: Optional[str] = None,
    offline: bool = False,
    use_cache: bool = True,
) -> AdvisoryIntel:
    """Enrich a CVE and/or GHSA from optional Cloudflare D1 mirror, GHSA, NVD v2, FIRST EPSS, and CISA KEV."""
    intel = AdvisoryIntel()
    token = github_token or os.environ.get("GITHUB_TOKEN")
    nvd_key = nvd_api_key or os.environ.get("NVD_API_KEY")
    mirror = (intel_mirror or os.environ.get("DELTA_T_INTEL_MIRROR") or "").strip().rstrip("/") or None

    if cve:
        norm_cve = cve.strip().upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", norm_cve):
            raise ValueError(f"Invalid CVE identifier: {cve!r} (expected CVE-YYYY-NNNN)")
        intel.cve_id = norm_cve

    if ghsa:
        norm_ghsa = ghsa.strip()
        if not re.fullmatch(r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}", norm_ghsa, re.I):
            raise ValueError(f"Invalid GHSA identifier: {ghsa!r} (expected GHSA-xxxx-xxxx-xxxx)")
        intel.ghsa_id = norm_ghsa.lower().replace("ghsa-", "GHSA-")

    # 0. Optional Cloudflare D1 Edge Mirror (fast single-call lookup; zero default phone-home)
    if mirror and not offline and (intel.cve_id or intel.ghsa_id):
        lookup_id = intel.cve_id or intel.ghsa_id or ""
        mdata = _http_get_json(
            f"{mirror}/api/v1/intel/{urllib.parse.quote(lookup_id)}",
            cache_key=f"mirror_{lookup_id}",
            ttl_seconds=1800,
            offline=offline,
            use_cache=use_cache,
            timeout=6,
        )
        if isinstance(mdata, dict):
            m_adv = mdata.get("advisory")
            m_epss = mdata.get("epss")
            m_kev = mdata.get("kev")
            if isinstance(m_adv, dict) and m_adv.get("cvss_vector"):
                intel.cve_id = intel.cve_id or (str(m_adv["cve_id"]).upper() if m_adv.get("cve_id") else None)
                intel.ghsa_id = intel.ghsa_id or (str(m_adv["ghsa_id"]) if m_adv.get("ghsa_id") else None)
                intel.cvss_vector = str(m_adv["cvss_vector"])
                intel.cvss_version = str(m_adv.get("cvss_version") or "3.1")
                sc_val = m_adv.get("base_score") if m_adv.get("base_score") is not None else m_adv.get("cvss_score")
                if sc_val is not None:
                    try:
                        intel.cvss_score = float(sc_val)
                    except (TypeError, ValueError):
                        pass
                intel.cvss_source = "delta-t-d1-mirror"
                if m_adv.get("cwe"):
                    intel.cwes.append(str(m_adv["cwe"]).upper())
                for cid in m_adv.get("cwe_ids") or []:
                    norm_c = str(cid).upper()
                    if norm_c not in intel.cwes:
                        intel.cwes.append(norm_c)
                if m_adv.get("summary"):
                    intel.summary = str(m_adv["summary"])[:280]
                intel.sources_consulted.append("delta-t-d1-mirror")
            if isinstance(m_epss, dict) and m_epss.get("epss") is not None:
                try:
                    intel.epss = float(m_epss["epss"])
                    intel.epss_percentile = float(m_epss["percentile"]) if m_epss.get("percentile") is not None else None
                    intel.epss_date = str(m_epss.get("score_date") or "") or None
                    if "delta-t-d1-mirror" not in intel.sources_consulted:
                        intel.sources_consulted.append("delta-t-d1-mirror")
                except (TypeError, ValueError):
                    pass
            if isinstance(m_kev, dict) and m_kev.get("cve_id"):
                intel.in_kev = True
                intel.kev_date_added = str(m_kev.get("date_added") or "")
                intel.kev_due_date = str(m_kev.get("due_date") or "")
                intel.kev_ransomware = str(m_kev.get("ransomware_use") or "Unknown")
                if "delta-t-d1-mirror" not in intel.sources_consulted:
                    intel.sources_consulted.append("delta-t-d1-mirror")
            # Short-circuit upstream NVD/FIRST/CISA round-trips when mirror answered completely
            if intel.cvss_vector and intel.cwes and (intel.epss is not None or not intel.cve_id):
                return intel

    # 1. GitHub Advisory Database
    if intel.ghsa_id:
        adv = _gh_api_get(
            f"advisories/{intel.ghsa_id}",
            token=token,
            cache_key=f"ghsa_{intel.ghsa_id}",
            offline=offline,
            use_cache=use_cache,
        )
        if isinstance(adv, dict) and adv.get("ghsa_id"):
            intel.sources_consulted.append("github-advisory")
            _extract_ghsa_fields(adv, intel)
        else:
            intel.notes.append(f"GHSA {intel.ghsa_id} unavailable ({'offline' if offline else 'API miss'}).")
    elif intel.cve_id:
        advs = _gh_api_get(
            f"advisories?cve_id={urllib.parse.quote(intel.cve_id)}",
            token=token,
            cache_key=f"ghsa_by_{intel.cve_id}",
            offline=offline,
            use_cache=use_cache,
        )
        if isinstance(advs, list) and advs and isinstance(advs[0], dict):
            intel.sources_consulted.append("github-advisory")
            _extract_ghsa_fields(advs[0], intel)

    # 2. NIST NVD API v2.0
    if intel.cve_id:
        nvd_headers = {"apiKey": nvd_key} if nvd_key else None
        nvd_data = _http_get_json(
            f"{_NVD_URL}?cveId={urllib.parse.quote(intel.cve_id)}",
            headers=nvd_headers,
            cache_key=f"nvd_{intel.cve_id}",
            ttl_seconds=6 * 3600,
            offline=offline,
            use_cache=use_cache,
        )
        if isinstance(nvd_data, dict) and nvd_data.get("vulnerabilities"):
            intel.sources_consulted.append("nvd-v2")
            _extract_nvd_fields(nvd_data, intel)
        elif not intel.cvss_vector:
            intel.notes.append(f"NVD v2 lookup for {intel.cve_id} unavailable ({'offline' if offline else 'API miss'}).")

        # 3. FIRST.org EPSS
        epss_res = fetch_epss(intel.cve_id, offline=offline, use_cache=use_cache)
        if epss_res is not None:
            intel.epss, intel.epss_percentile, intel.epss_date = epss_res
            intel.sources_consulted.append("first-epss")

        # 4. CISA KEV
        kev_rec = check_cisa_kev(
            intel.cve_id,
            kev_file=kev_file,
            offline=offline,
            use_cache=use_cache,
        )
        kev_consulted = False
        if kev_file:
            kev_consulted = Path(kev_file).expanduser().is_file()
        elif not offline:
            kev_consulted = True
        elif use_cache:
            kev_consulted = _read_cache("cisa_kev_catalog", 12 * 3600, allow_stale=True) is not None
        if kev_consulted:
            intel.sources_consulted.append("cisa-kev-file" if kev_file else "cisa-kev")
        if kev_rec:
            intel.in_kev = True
            intel.kev_date_added = kev_rec.get("dateAdded")
            intel.kev_due_date = kev_rec.get("dueDate")
            intel.kev_ransomware = kev_rec.get("knownRansomwareCampaignUse")

    return intel
