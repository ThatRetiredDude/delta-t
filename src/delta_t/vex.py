# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 ThatRetiredDude
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""OpenVEX v0.2.0 serializer for Δt (delta-t) assessments (zero external dependencies)."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from typing import Any, Dict, List, Optional, Sequence
import urllib.parse

from ._version import __version__
from .calculator import AutoAssessment

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"

_PURL_TYPE_MAP = {
    "pypi": "pypi",
    "pip": "pypi",
    "python": "pypi",
    "npm": "npm",
    "node": "npm",
    "cargo": "cargo",
    "rust": "cargo",
    "go": "golang",
    "golang": "golang",
    "maven": "maven",
    "nuget": "nuget",
    "gem": "gem",
    "composer": "composer",
    "generic": "generic",
}

_PRUNED_RULE_IDS = frozenset({"A-DEV-DEP-ONLY", "A-PKG-UNIMPORTED"})


def _build_product_purl(assessment: AutoAssessment) -> str:
    pkg = assessment.extra_factors.get("package")
    if isinstance(pkg, str) and ":" in pkg:
        eco_raw, name_raw = pkg.split(":", 1)
        eco = _PURL_TYPE_MAP.get(eco_raw.strip().lower(), "generic")
        name = name_raw.strip()
        if name:
            if eco == "npm" and name.startswith("@") and "/" in name:
                scope, pkg_name = name.split("/", 1)
                return f"pkg:npm/{urllib.parse.quote(scope, safe='')}/{urllib.parse.quote(pkg_name, safe='')}"
            return f"pkg:{eco}/{urllib.parse.quote(name, safe='/')}"
    if assessment.repo.registry is not None:
        eco = _PURL_TYPE_MAP.get(assessment.repo.registry.ecosystem.lower(), "generic")
        name = assessment.repo.registry.package_name.strip()
        if name:
            return f"pkg:{eco}/{urllib.parse.quote(name, safe='/')}"
    repo_clean = (assessment.repo.full_name or "local/repository").strip().lstrip("/")
    return f"pkg:generic/{urllib.parse.quote(repo_clean, safe='/')}"


def _build_vulnerability_obj(assessment: AutoAssessment) -> Dict[str, str]:
    adv = assessment.advisory
    if adv and adv.cve_id:
        cid = adv.cve_id.upper()
        return {
            "@id": f"https://nvd.nist.gov/vuln/detail/{urllib.parse.quote(cid, safe='')}",
            "name": cid,
        }
    if adv and adv.ghsa_id:
        gid = adv.ghsa_id
        return {
            "@id": f"https://github.com/advisories/{urllib.parse.quote(gid, safe='')}",
            "name": gid,
        }
    cwe_id = assessment.cwe.cwe_id
    cwe_num = cwe_id.upper().replace("CWE-", "")
    if cwe_num.isdigit():
        return {
            "@id": f"https://cwe.mitre.org/data/definitions/{cwe_num}.html",
            "name": cwe_id,
        }
    return {
        "@id": f"urn:delta-t:weakness:{urllib.parse.quote(cwe_id, safe='')}",
        "name": cwe_id,
    }


def _find_reachability_pruning(assessment: AutoAssessment) -> Optional[str]:
    for entry in assessment.audit_trail.get("A_accessibility", []):
        if entry.rule_id in _PRUNED_RULE_IDS:
            return f"{entry.rule_id}: {entry.signal} [{entry.effect}]"
    return None


def assessments_to_openvex(
    assessments: Sequence[AutoAssessment],
    *,
    author: str = "delta-t",
    document_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Convert one or more AutoAssessments into a compliant OpenVEX v0.2.0 JSON document."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    statements: List[Dict[str, Any]] = []

    for assessment in assessments:
        cv = assessment.carver_v
        mt = cv.mitigation_tempo
        assert cv.ooda is not None

        vuln_obj = _build_vulnerability_obj(assessment)
        product_purl = _build_product_purl(assessment)
        pruned_evidence = _find_reachability_pruning(assessment)

        stmt: Dict[str, Any] = {
            "vulnerability": vuln_obj,
            "timestamp": now_iso,
            "products": [{"@id": product_purl}],
        }

        if pruned_evidence is not None:
            stmt["status"] = "not_affected"
            stmt["justification"] = "vulnerable_code_not_in_execute_path"
            stmt["impact_statement"] = (
                f"Δt reachability pruning determined the vulnerable component is not on the production execution path "
                f"({pruned_evidence})."
            )
        else:
            stmt["status"] = "affected"
            stmt["action_statement"] = (
                f"CISA SSVC={cv.ssvc_decision} ({cv.ssvc_inputs.role if cv.ssvc_inputs else 'coordinator'}) | "
                f"Δt={cv.ooda.delta_t_human} ({cv.ooda.status}, ρ={cv.ooda.rho:.2f}x) | "
                f"MT:{mt.score} (τ_D={cv.ooda.tau_d_human}) | "
                f"SLA: {cv.bod_22_01_sla} | "
                f"80% Guardrail: {mt.recommended_80pct_action}"
            )
            stmt["action_statement_timestamp"] = now_iso

        statements.append(stmt)

    if document_id:
        doc_id = document_id
    else:
        seed_parts = [
            f"{s['vulnerability']['name']}:{s['products'][0]['@id']}:{s['status']}"
            for s in statements
        ]
        digest = hashlib.sha256("|".join(seed_parts).encode("utf-8")).hexdigest()[:24]
        doc_id = f"https://deltat.dev/openvex/{digest}"

    return {
        "@context": OPENVEX_CONTEXT,
        "@id": doc_id,
        "author": author,
        "timestamp": now_iso,
        "version": 1,
        "tooling": f"delta-t/{__version__}",
        "statements": statements,
    }
