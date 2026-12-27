# SPDX-License-Identifier: Apache-2.0
"""v0.3.5 50-Case Python <-> Cloudflare Edge JS Golden-Vector Parity Suite.

Verifies that `src/delta_t/calculator.py` + `model.py` + `cvss.py` and
`cloudflare-companion/src/worker.mjs` + `engine_data.mjs` produce identical
CVSS scores, CARVER-V axes, SSVC decisions (Coordinator v2.0.3, Deployer v1.0.0,
Human Impact v1.0.0, deployer-legacy), and Δt / ρ / EPSS constant-hazard outputs
across 50 diverse deterministic test cases.

Fails loudly (never skips silently) when DELTA_T_REQUIRE_NODE=1 is set in CI.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from delta_t import assess_vulnerability
from delta_t.cvss import parse_cvss
from delta_t.model import MT_TAU_D_MINUTES, compute_ooda_metrics

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKER_PATH = REPO_ROOT / "cloudflare-companion" / "src" / "worker.mjs"


def _build_50_golden_cases() -> list[dict]:
    """50 deterministic scenarios exercising CVSS 3.0/3.1/4.0/CBS, CWEs, VRTs, EPSS, KEV, exposure, mission, SSVC roles."""
    v31_rce = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    v31_crit_sc = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    v31_xss = "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"
    v31_dos = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
    v31_local = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    v31_phys = "CVSS:3.1/AV:P/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H"
    v31_adj = "CVSS:3.1/AV:A/AC:H/PR:H/UI:R/S:C/C:L/I:H/A:L"
    v31_zero = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
    v30_rce = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    v40_rce = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    v40_pivot = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
    v40_auy = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y"
    v40_aun = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:N"
    v40_safety = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/S:P/AU:Y"
    v40_low_atp = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
    v40_zero = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
    v40_ea = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A"
    v40_ep = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P"

    cases = [
        # 1-10: Core CVSS versions + CWEs (coordinator)
        {"id": 1, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "internet", "mission_tier": "prod", "data": "standard", "mt": 4},
        {"id": 2, "cwe": "CWE-78", "cvss": v31_crit_sc, "exposure": "internet", "mission_tier": "hvasset", "data": "secrets-pii", "in_kev": True, "mt": 5},
        {"id": 3, "cwe": "CWE-79", "cvss": v31_xss, "exposure": "internet", "mission_tier": "prod", "data": "standard", "mt": 4},
        {"id": 4, "cwe": "CWE-400", "cvss": v31_dos, "exposure": "internet", "mission_tier": "prod", "data": "standard", "mt": 4},
        {"id": 5, "cwe": "CWE-269", "cvss": v31_local, "exposure": "internet", "mission_tier": "prod", "data": "standard", "mt": 3},
        {"id": 6, "cwe": "CWE-287", "cvss": v31_phys, "exposure": "internet", "mission_tier": "hvasset", "data": "secrets-pii", "mt": 2},
        {"id": 7, "cwe": "CWE-306", "cvss": v31_adj, "exposure": "internal", "mission_tier": "internal", "data": "standard", "mt": 3},
        {"id": 8, "cwe": "CWE-693", "cvss": v31_zero, "exposure": "internet", "mission_tier": "prod", "data": "standard", "mt": 4},
        {"id": 9, "cwe": "CWE-89", "cvss": v30_rce, "exposure": "internet", "mission_tier": "prod", "data": "standard", "has_poc": True, "mt": 3},
        {"id": 10, "cwe": "CWE-502", "cvss": "8.8", "exposure": "internet", "mission_tier": "prod", "data": "standard", "mt": 3},
        # 11-20: CVSS 4.0 features (AU, E, S:P, AT:P, zero, pivot)
        {"id": 11, "cwe": "CWE-94", "cvss": v40_rce, "exposure": "internet", "mission_tier": "prod", "data": "standard", "mt": 4},
        {"id": 12, "cwe": "CWE-918", "cvss": v40_pivot, "exposure": "internet", "mission_tier": "hvasset", "data": "secrets-pii", "in_kev": True, "kev_ransomware": True, "mt": 2},
        {"id": 13, "cwe": "CWE-89", "cvss": v40_auy, "exposure": "internet", "mission_tier": "prod", "data": "standard", "mt": 4},
        {"id": 14, "cwe": "CWE-89", "cvss": v40_aun, "exposure": "internet", "mission_tier": "prod", "data": "standard", "mt": 4},
        {"id": 15, "cwe": "CWE-78", "cvss": v40_safety, "exposure": "internet", "mission_tier": "sandbox", "data": "public", "mt": 3},
        {"id": 16, "cwe": "CWE-200", "cvss": v40_low_atp, "exposure": "internet", "mission_tier": "prod", "data": "standard", "has_poc": True, "mt": 4},
        {"id": 17, "cwe": "CWE-693", "cvss": v40_zero, "exposure": "internet", "mission_tier": "sandbox", "data": "public", "mt": 5},
        {"id": 18, "cwe": "CWE-89", "cvss": v40_ea, "exposure": "internet", "mission_tier": "prod", "data": "standard", "mt": 4},
        {"id": 19, "cwe": "CWE-89", "cvss": v40_ep, "exposure": "internet", "mission_tier": "prod", "data": "standard", "mt": 4},
        {"id": 20, "cwe": "CWE-787", "cvss": v31_rce, "exposure": "internet", "mission_tier": "hvasset", "data": "standard", "in_kev": True, "mt": 1},
        # 21-30: EPSS survival boundaries & KEV/PoC/ransomware combinations
        {"id": 21, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "internet", "mission_tier": "prod", "data": "standard", "epss": 0.0, "mt": 4},
        {"id": 22, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "internet", "mission_tier": "prod", "data": "standard", "epss": 0.002, "mt": 4},
        {"id": 23, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "internet", "mission_tier": "prod", "data": "standard", "epss": 0.05, "mt": 4},
        {"id": 24, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "internet", "mission_tier": "prod", "data": "standard", "epss": 0.20, "mt": 4},
        {"id": 25, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "internet", "mission_tier": "prod", "data": "standard", "epss": 0.55, "mt": 3},
        {"id": 26, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "internet", "mission_tier": "prod", "data": "standard", "epss": 0.85, "mt": 5},
        {"id": 27, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "internet", "mission_tier": "prod", "data": "standard", "epss": 1.0, "mt": 4},
        {"id": 28, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "airgapped", "mission_tier": "hvasset", "data": "secrets-pii", "in_kev": True, "epss": 0.92, "mt": 2},
        {"id": 29, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "auth-internet", "mission_tier": "prod", "data": "regulated", "has_poc": True, "epss": 0.35, "mt": 3},
        {"id": 30, "cwe": "CWE-99999", "cvss": v31_rce, "exposure": "internal", "mission_tier": "internal", "data": "standard", "mt": 3},
        # 31-42: Authentic CERT/CC Deployer v1.0.0 (72-row) + Human Impact v1.0.0 (16-row)
        {"id": 31, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "internet", "mission_tier": "prod", "data": "standard", "ssvc_role": "deployer", "mt": 4},
        {"id": 32, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "auth-internet", "mission_tier": "prod", "data": "standard", "in_kev": True, "ssvc_role": "deployer", "mt": 4},
        {"id": 33, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "auth-internet", "ssvc_exposure": "controlled", "mission_tier": "hvasset", "safety_impact": "critical", "in_kev": True, "ssvc_role": "deployer", "mt": 3},
        {"id": 34, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "airgapped", "mission_tier": "sandbox", "data": "public", "ssvc_role": "deployer", "mt": 3},
        {"id": 35, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "internet", "mission_tier": "hvasset", "data": "secrets-pii", "ssvc_role": "deployer", "mt": 4},
        {"id": 36, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "internet", "mission_tier": "hvasset", "safety_impact": "marginal", "has_poc": True, "ssvc_role": "deployer", "mt": 4},
        {"id": 37, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "internet", "mission_tier": "hvasset", "safety_impact": "critical", "has_poc": True, "ssvc_role": "deployer", "mt": 4},
        {"id": 38, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "internet", "mission_tier": "hvasset", "safety_impact": "critical", "in_kev": True, "ssvc_role": "deployer", "mt": 5},
        {"id": 39, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "internet", "mission_tier": "sandbox", "safety_impact": "catastrophic", "ssvc_role": "deployer", "mt": 3},
        {"id": 40, "cwe": "CWE-89", "cvss": v40_aun, "exposure": "internet", "mission_tier": "prod", "safety_impact": "catastrophic", "in_kev": True, "ssvc_role": "deployer", "mt": 2},
        {"id": 41, "cwe": "CWE-78", "cvss": v40_safety, "exposure": "internet", "mission_tier": "prod", "in_kev": True, "ssvc_role": "deployer", "mt": 4},
        {"id": 42, "cwe": "CWE-78", "cvss": v31_local, "exposure": "internet", "mission_tier": "prod", "ssvc_role": "deployer", "mt": 3},
        # 43-44: Additional Deployer exposure/safety combinations
        {"id": 43, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "internal", "mission_tier": "prod", "has_poc": True, "ssvc_role": "deployer", "mt": 4},
        {"id": 44, "cwe": "CWE-89", "cvss": v31_rce, "exposure": "internet", "ssvc_exposure": "small", "mission_tier": "hvasset", "safety_impact": "marginal", "has_poc": True, "ssvc_role": "deployer", "mt": 3},
        # 45-50: Bugcrowd VRT presets (P1..P5 + named VRT class)
        {"id": 45, "vrt": "P1", "exposure": "internet", "mission_tier": "prod", "data": "standard", "mt": 4},
        {"id": 46, "vrt": "P2", "exposure": "internet", "mission_tier": "hvasset", "data": "secrets-pii", "mt": 3},
        {"id": 47, "vrt": "P3", "exposure": "internet", "mission_tier": "prod", "data": "standard", "mt": 4},
        {"id": 48, "vrt": "P4", "exposure": "internal", "mission_tier": "internal", "data": "standard", "mt": 4},
        {"id": 49, "vrt": "P5", "exposure": "internet", "mission_tier": "sandbox", "data": "public", "mt": 5},
        {"id": 50, "vrt": "sqli", "exposure": "internet", "mission_tier": "hvasset", "safety_impact": "critical", "in_kev": True, "ssvc_role": "deployer", "mt": 4},
    ]
    assert len(cases) == 50
    return cases


class TestPythonJsGoldenParity(unittest.TestCase):
    def setUp(self) -> None:
        if not shutil.which("node"):
            if os.environ.get("DELTA_T_REQUIRE_NODE") == "1":
                self.fail("node is required when DELTA_T_REQUIRE_NODE=1")
            self.skipTest("node not installed")

    def test_50_golden_vectors_exact_python_vs_edge_worker_parity(self) -> None:
        cases = _build_50_golden_cases()
        js_script = f"""
import crypto from "node:crypto";
globalThis.crypto.subtle.timingSafeEqual = (a, b) => crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
import worker from {json.dumps(WORKER_PATH.as_uri())};
globalThis.fetch = async () => new Response("{{}}", {{ status: 404 }});
const env = {{
  APP_VERSION: "0.4.3",
  DB: {{ prepare: () => ({{ bind() {{ return this; }}, first: async () => null, all: async () => ({{ results: [] }}), run: async () => ({{}}) }}) }},
}};
const ctx = {{ waitUntil(p) {{ p.catch(() => {{}}); }} }};
const cases = {json.dumps(cases)};
const out = [];
for (const c of cases) {{
  const payload = {{
    repo: "local/parity-target",
    exposure: c.exposure || "internet",
    mission_tier: c.mission_tier || "prod",
    data: c.data || "standard",
    ssvc_role: c.ssvc_role || "coordinator",
    mt: c.mt,
  }};
  if (c.cwe) payload.cwe = c.cwe;
  if (c.cvss) payload.cvss = c.cvss;
  if (c.vrt) payload.vrt = c.vrt;
  if (c.in_kev !== undefined) payload.in_kev = c.in_kev;
  if (c.kev_ransomware !== undefined) payload.kev_ransomware = c.kev_ransomware;
  if (c.has_poc !== undefined) payload.has_poc = c.has_poc;
  if (c.epss !== undefined) payload.epss = c.epss;
  if (c.safety_impact) payload.safety_impact = c.safety_impact;
  if (c.ssvc_exposure) payload.ssvc_exposure = c.ssvc_exposure;
  if (c.mission_impact) payload.mission_impact = c.mission_impact;

  const req = new Request("https://deltat.dev/api/v1/assess", {{
    method: "POST",
    headers: {{ "Content-Type": "application/json" }},
    body: JSON.stringify(payload),
  }});
  const resp = await worker.fetch(req, env, ctx);
  const body = await resp.json();
  out.push({{ id: c.id, status: resp.status, body }});
}}
console.log(JSON.stringify(out));
"""
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", js_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        js_results = {row["id"]: row for row in json.loads(proc.stdout.strip().splitlines()[-1])}

        with tempfile.TemporaryDirectory() as td:
            # Empty local repo -> visibility='unknown', zero crown jewels, zero forks (matches mocked 404 edge repo)
            for c in cases:
                cid = c["id"]
                with self.subTest(case_id=cid, cwe=c.get("cwe"), vrt=c.get("vrt"), role=c.get("ssvc_role", "coordinator")):
                    js_row = js_results[cid]
                    self.assertEqual(js_row["status"], 200, f"Case {cid} failed in worker: {js_row}")
                    js = js_row["body"]

                    py_res = assess_vulnerability(
                        repo_target=td,
                        cwe=c.get("cwe"),
                        cvss=c.get("cvss"),
                        vrt=c.get("vrt"),
                        exposure=c.get("exposure", "internet"),
                        mission_tier=c.get("mission_tier", "prod"),
                        data_sensitivity=c.get("data", "standard"),
                        in_kev=c.get("in_kev"),
                        kev_ransomware=c.get("kev_ransomware"),
                        has_poc=c.get("has_poc"),
                        epss=c.get("epss"),
                        ssvc_role=c.get("ssvc_role", "coordinator"),
                        safety_impact=c.get("safety_impact", "auto"),
                        ssvc_exposure=c.get("ssvc_exposure", "auto"),
                        offline=True,
                    )
                    py = py_res.to_dict()

                    # 1. Exact CVSS version & effective/base score parity
                    self.assertEqual(js["cvss"]["version"], py["inputs"]["cvss"]["version"])
                    py_cvss_score = (
                        py["inputs"]["cvss"]["effective_score"]
                        if py["inputs"]["cvss"]["version"] == "4.0"
                        else py["inputs"]["cvss"]["base_score"]
                    )
                    self.assertEqual(js["cvss"]["base_score"], py_cvss_score)

                    # 2. Exact CARVER-V 6-axis parity (C, A, R, V, E, Rz)
                    py_ax_full = py["carver_v"]["axes"]
                    py_ax = {
                        "C": py_ax_full["C_criticality"],
                        "A": py_ax_full["A_accessibility"],
                        "R": py_ax_full["R_recuperability"],
                        "V": py_ax_full["V_vulnerability"],
                        "E": py_ax_full["E_effect"],
                        "Rz": py_ax_full["Rz_recognizability"],
                    }
                    js_ax = js["carver_v"]["axes"]
                    for axis in ("C", "A", "R", "V", "E", "Rz"):
                        self.assertEqual(
                            js_ax[axis],
                            py_ax[axis],
                            f"Case {cid} axis {axis} drift: JS={js_ax} vs PY={py_ax}",
                        )

                    # 3. Exact SSVC decision, role-neutral keys, schema & tree parity
                    self.assertEqual(js["schema_version"], py["schema_version"])
                    self.assertEqual(js["carver_v"]["ssvc_decision"], py["carver_v"]["ssvc_decision"])
                    self.assertEqual(js["carver_v"]["gov_cisa_ssvc_decision"], py["carver_v"]["gov_cisa_ssvc_decision"])
                    if c.get("ssvc_role") == "deployer":
                        self.assertIsNone(js["carver_v"]["gov_cisa_ssvc_decision"])
                    py_tree = py["carver_v"]["ssvc_decision_tree"]
                    js_tree = js["carver_v"]["ssvc_decision_tree"]
                    self.assertEqual(js_tree["tree_id"], py_tree["tree_id"])
                    self.assertEqual(js_tree["decision"], py_tree["decision"])
                    self.assertEqual(js_tree["exploitation"], py_tree["exploitation"])
                    self.assertEqual(js_tree["automatable"], py_tree["automatable"])
                    self.assertEqual(
                        js_tree["input_provenance"],
                        py_tree["input_provenance"],
                        f"Case {cid} input_provenance drift: JS={js_tree['input_provenance']} vs PY={py_tree['input_provenance']}",
                    )
                    if c.get("ssvc_role") == "deployer":
                        for k in ("exposure", "safety_impact", "mission_impact", "human_impact", "coordinator_equivalent"):
                            self.assertEqual(js_tree[k], py_tree[k], f"Case {cid} Deployer tree[{k!r}] drift")

                    # 4. Exact OODA Δt / ρ / τ_A / τ_D / status / EPSS survival parity at the same explicit MT
                    mt_val = c["mt"]
                    py_ooda = compute_ooda_metrics(
                        mt_score=mt_val,
                        tau_d_minutes=MT_TAU_D_MINUTES[mt_val],
                        accessibility=py_ax["A"],
                        vulnerability=py_ax["V"],
                        recognizability=py_ax["Rz"],
                        in_kev=bool(py_res.extra_factors.get("in_kev")),
                        kev_ransomware=bool(py_res.extra_factors.get("kev_ransomware")),
                        has_poc=bool(py_res.extra_factors.get("has_poc")),
                        exploit_maturity=py_res.cvss.exploit_maturity,
                        epss=py_res.extra_factors.get("epss"),
                        telemetry_confidence="medium",
                    ).to_dict()
                    js_ooda = js["delta_t"]
                    self.assertEqual(js_ooda["tau_d_minutes"], py_ooda["tau_d_minutes"])
                    self.assertEqual(js_ooda["tau_a_minutes"], py_ooda["tau_a_minutes"])
                    self.assertEqual(js_ooda["delta_t_minutes"], py_ooda["delta_t_minutes"])
                    self.assertEqual(js_ooda["rho"], py_ooda["rho"])
                    self.assertEqual(js_ooda["status"], py_ooda["status"])
                    self.assertEqual(js_ooda["adversary_tempo_index"], py_ooda["adversary_tempo_index"])
                    if py_ooda.get("survival") is not None:
                        self.assertIsNotNone(js_ooda.get("survival"))
                        for sk in (
                            "lambda_per_day",
                            "p_exploitation_activity_14d_unmitigated",
                            "p_exploitation_activity_14d_guarded",
                            "modeled_14d_exposure_reduction",
                        ):
                            self.assertEqual(
                                js_ooda["survival"][sk],
                                py_ooda["survival"][sk],
                                f"Case {cid} survival[{sk!r}] drift: JS={js_ooda['survival']} vs PY={py_ooda['survival']}",
                            )

    def test_v042_mission_tier_auto_mission_impact_exposure_and_fail_closed_hi(self) -> None:
        v31_rce = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        v31_local = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
        v31_phys = "CVSS:3.1/AV:P/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H"

        extra_cases = [
            # Perplexity F3: mission_tier="auto" + secrets-pii -> C=5 -> mef_failure (carver_c_inferred)
            {
                "id": "f3-auto-high-c",
                "cwe": "CWE-89",
                "cvss": v31_rce,
                "exposure": "internet",
                "mission_tier": "auto",
                "data": "secrets-pii",
                "in_kev": True,
                "ssvc_role": "deployer",
                "mt": 3,
            },
            # Perplexity F3: mission_tier="auto" + standard -> C=2 -> degraded (carver_c_inferred)
            {
                "id": "f3-auto-low-c",
                "cwe": "CWE-89",
                "cvss": v31_rce,
                "exposure": "internet",
                "mission_tier": "auto",
                "data": "standard",
                "in_kev": True,
                "ssvc_role": "deployer",
                "mt": 3,
            },
            # Perplexity F2/F3: explicit mission_impact="mission_failure" -> HI="very high" -> IMMEDIATE
            {
                "id": "f2-mission-failure",
                "cwe": "CWE-89",
                "cvss": v31_rce,
                "exposure": "internet",
                "mission_tier": "prod",
                "mission_impact": "mission_failure",
                "in_kev": True,
                "ssvc_role": "deployer",
                "mt": 4,
            },
            # ChatGPT 2B: explicit exposure="internet" + AV:L keeps Deployer exposure="open"
            {
                "id": "2b-internet-avl",
                "cwe": "CWE-78",
                "cvss": v31_local,
                "exposure": "internet",
                "mission_tier": "prod",
                "in_kev": True,
                "ssvc_role": "deployer",
                "mt": 3,
            },
            # ChatGPT 2B: exposure="auto" + AV:L infers "controlled" (cvss_av_inferred)
            {
                "id": "2b-auto-avl",
                "cwe": "CWE-78",
                "cvss": v31_local,
                "exposure": "auto",
                "mission_tier": "prod",
                "in_kev": True,
                "ssvc_role": "deployer",
                "mt": 3,
            },
            # ChatGPT 2B: exposure="auto" + AV:P infers "small" (cvss_av_inferred)
            {
                "id": "2b-auto-avp",
                "cwe": "CWE-287",
                "cvss": v31_phys,
                "exposure": "auto",
                "mission_tier": "hvasset",
                "ssvc_role": "deployer",
                "mt": 2,
            },
            # Coordinator role-neutral vs gov_cisa_ssvc_decision check
            {
                "id": "coord-role-neutral",
                "cwe": "CWE-89",
                "cvss": v31_rce,
                "exposure": "internet",
                "mission_tier": "hvasset",
                "in_kev": True,
                "ssvc_role": "coordinator",
                "mt": 4,
            },
        ]

        js_script = f"""
import crypto from "node:crypto";
globalThis.crypto.subtle.timingSafeEqual = (a, b) => crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
import worker, {{ lookupHumanImpactEdge }} from {json.dumps(WORKER_PATH.as_uri())};
globalThis.fetch = async () => new Response("{{}}", {{ status: 404 }});
const env = {{
  APP_VERSION: "0.4.3",
  DB: {{ prepare: () => ({{ bind() {{ return this; }}, first: async () => null, all: async () => ({{ results: [] }}), run: async () => ({{}}) }}) }},
}};
const ctx = {{ waitUntil(p) {{ p.catch(() => {{}}); }} }};
const cases = {json.dumps(extra_cases)};
const out = [];
for (const c of cases) {{
  const payload = {{
    repo: "local/parity-target",
    cwe: c.cwe,
    cvss: c.cvss,
    exposure: c.exposure,
    mission_tier: c.mission_tier,
    data: c.data || "standard",
    ssvc_role: c.ssvc_role,
    mt: c.mt,
  }};
  if (c.in_kev !== undefined) payload.in_kev = c.in_kev;
  if (c.mission_impact) payload.mission_impact = c.mission_impact;
  const req = new Request("https://deltat.dev/api/v1/assess", {{
    method: "POST",
    headers: {{ "Content-Type": "application/json" }},
    body: JSON.stringify(payload),
  }});
  const resp = await worker.fetch(req, env, ctx);
  out.push({{ id: c.id, status: resp.status, body: await resp.json() }});
}}
let hiError = null;
try {{
  lookupHumanImpactEdge("negligible", "unknown_mission_impact");
}} catch (e) {{
  hiError = String(e.message || e);
}}
console.log(JSON.stringify({{ cases: out, hiError }}));
"""
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", js_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        parsed = json.loads(proc.stdout.strip().splitlines()[-1])
        js_map = {row["id"]: row for row in parsed["cases"]}

        # Perplexity F7: unknown CERT/CC Human Impact composite MUST fail closed in worker.mjs
        self.assertIsNotNone(parsed["hiError"])
        self.assertIn("Unknown CERT/CC Human Impact composite", parsed["hiError"])

        with tempfile.TemporaryDirectory() as td:
            for c in extra_cases:
                cid = c["id"]
                with self.subTest(case_id=cid):
                    self.assertEqual(js_map[cid]["status"], 200)
                    js = js_map[cid]["body"]
                    py = assess_vulnerability(
                        repo_target=td,
                        cwe=c["cwe"],
                        cvss=c["cvss"],
                        exposure=c["exposure"],
                        mission_tier=c["mission_tier"],
                        data_sensitivity=c.get("data", "standard"),
                        in_kev=c.get("in_kev"),
                        ssvc_role=c["ssvc_role"],
                        mission_impact=c.get("mission_impact"),
                        offline=True,
                    ).to_dict()

                    self.assertEqual(js["schema_version"], "carver-v/1.1-draft")
                    self.assertEqual(py["schema_version"], "carver-v/1.1-draft")
                    self.assertEqual(js["carver_v"]["ssvc_decision"], py["carver_v"]["ssvc_decision"])
                    self.assertEqual(js["carver_v"]["gov_cisa_ssvc_decision"], py["carver_v"]["gov_cisa_ssvc_decision"])

                    js_tree = js["carver_v"]["ssvc_decision_tree"]
                    py_tree = py["carver_v"]["ssvc_decision_tree"]
                    self.assertEqual(js_tree["input_provenance"], py_tree["input_provenance"])
                    if c["ssvc_role"] == "deployer":
                        self.assertIsNone(js["carver_v"]["gov_cisa_ssvc_decision"])
                        for k in ("exposure", "safety_impact", "mission_impact", "human_impact", "decision"):
                            self.assertEqual(js_tree[k], py_tree[k], f"{cid} Deployer tree[{k!r}] drift")

            # Spot-check key invariants directly
            self.assertEqual(js_map["f3-auto-high-c"]["body"]["carver_v"]["ssvc_decision_tree"]["mission_impact"], "mef_failure")
            self.assertEqual(
                js_map["f3-auto-high-c"]["body"]["carver_v"]["ssvc_decision_tree"]["input_provenance"]["mission_impact_source"],
                "carver_c_inferred",
            )
            self.assertEqual(js_map["f2-mission-failure"]["body"]["carver_v"]["ssvc_decision"], "IMMEDIATE")
            self.assertEqual(js_map["2b-internet-avl"]["body"]["carver_v"]["ssvc_decision_tree"]["exposure"], "open")
            self.assertEqual(
                js_map["2b-internet-avl"]["body"]["carver_v"]["ssvc_decision_tree"]["input_provenance"]["exposure_source"],
                "system_exposure_flag",
            )
            self.assertEqual(js_map["2b-auto-avl"]["body"]["carver_v"]["ssvc_decision_tree"]["exposure"], "controlled")
            self.assertEqual(js_map["2b-auto-avp"]["body"]["carver_v"]["ssvc_decision_tree"]["exposure"], "small")
            self.assertEqual(js_map["coord-role-neutral"]["body"]["carver_v"]["gov_cisa_ssvc_decision"], "ACT")

    def test_v043_negative_cvss_and_input_parity(self) -> None:
        """Perplexity N1 & ChatGPT F1/F3: exact negative CVSS + input validation parity across Python & Edge JS."""
        malformed_vectors = [
            # Incomplete CVSS v3.0 / v3.1 (missing mandatory base metrics)
            "CVSS:3.1/AV:N",
            "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            # Duplicate mandatory & optional CVSS v3 metrics
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/AV:L",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/E:H",
            # Unknown CVSS v3 metric & invalid optional temporal/env values
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/FOO:BAR",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/RL:Z",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:Z",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/AT:N",
            # Incomplete CVSS v4.0 (missing mandatory base metrics)
            "CVSS:4.0/AV:N",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N",
            # Duplicate mandatory & optional CVSS v4 metrics
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/VC:L",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A/E:P",
            # Unknown CVSS v4 metric & invalid U: value
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/RL:O",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/U:Blue",
            # Empty path segments & leading/trailing slashes
            "CVSS:3.1/AV:N//AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",
            "/CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            # Duplicate / non-trailing /MT: tokens
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MT:3/MT:4",
            "CVSS:3.1/MT:4/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            # Misplaced / duplicate / unsupported CVSS: prefixes & out-of-range CBS
            "AV:N/CVSS:3.1/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
            "CVSS:4/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "CBS:10.5",
        ]
        invalid_enum_cases = [
            {"id": "bad-exposure", "py_kw": {"exposure": "dmz"}, "js_payload": {"exposure": "dmz"}},
            {"id": "bad-mission", "py_kw": {"mission_tier": "staging"}, "js_payload": {"mission_tier": "staging"}},
            {"id": "bad-data", "py_kw": {"data_sensitivity": "regulared"}, "js_payload": {"data": "regulared"}},
        ]

        # 1. Python must reject every malformed vector and invalid enum
        for vec in malformed_vectors:
            with self.subTest(engine="python", cvss=vec):
                with self.assertRaises(ValueError, msg=f"Python parse_cvss unexpectedly accepted {vec!r}"):
                    parse_cvss(vec)

        with tempfile.TemporaryDirectory() as td:
            for item in invalid_enum_cases:
                with self.subTest(engine="python", case=item["id"]):
                    with self.assertRaises(ValueError):
                        assess_vulnerability(
                            repo_target=td,
                            cwe="CWE-89",
                            cvss="8.8",
                            offline=True,
                            **item["py_kw"],
                        )

        # 2. Cloudflare Edge worker must reject the exact same vectors (parseCvssEdge + HTTP 400) & enums (HTTP 400)
        js_script = f"""
import crypto from "node:crypto";
globalThis.crypto.subtle.timingSafeEqual = (a, b) => crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
import worker, {{ parseCvssEdge }} from {json.dumps(WORKER_PATH.as_uri())};
globalThis.fetch = async () => new Response("{{}}", {{ status: 404 }});
const env = {{
  APP_VERSION: "0.4.3",
  DB: {{ prepare: () => ({{ bind() {{ return this; }}, first: async () => null, all: async () => ({{ results: [] }}), run: async () => ({{}}) }}) }},
}};
const ctx = {{ waitUntil(p) {{ p.catch(() => {{}}); }} }};

const vecs = {json.dumps(malformed_vectors)};
const vecResults = [];
for (const v of vecs) {{
  let parseThrew = false;
  try {{
    parseCvssEdge(v);
  }} catch (_) {{
    parseThrew = true;
  }}
  const resp = await worker.fetch(new Request("https://deltat.dev/api/v1/assess", {{
    method: "POST",
    headers: {{ "Content-Type": "application/json" }},
    body: JSON.stringify({{ repo: "local/parity-target", cwe: "CWE-89", cvss: v }}),
  }}), env, ctx);
  vecResults.push({{ vec: v, parseThrew, httpStatus: resp.status }});
}}

const enumCases = {json.dumps([{"id": x["id"], "js_payload": x["js_payload"]} for x in invalid_enum_cases])};
const enumResults = [];
for (const ec of enumCases) {{
  const resp = await worker.fetch(new Request("https://deltat.dev/api/v1/assess", {{
    method: "POST",
    headers: {{ "Content-Type": "application/json" }},
    body: JSON.stringify({{ repo: "local/parity-target", cwe: "CWE-89", cvss: "8.8", ...ec.js_payload }}),
  }}), env, ctx);
  enumResults.push({{ id: ec.id, httpStatus: resp.status }});
}}
console.log(JSON.stringify({{ vecResults, enumResults }}));
"""
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", js_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        res = json.loads(proc.stdout.strip().splitlines()[-1])

        self.assertEqual(len(res["vecResults"]), len(malformed_vectors))
        for row in res["vecResults"]:
            with self.subTest(engine="edge", cvss=row["vec"]):
                self.assertTrue(row["parseThrew"], f"parseCvssEdge unexpectedly accepted {row['vec']!r}")
                self.assertEqual(row["httpStatus"], 400, f"/api/v1/assess did not return 400 for {row['vec']!r}")

        for row in res["enumResults"]:
            with self.subTest(engine="edge", case=row["id"]):
                self.assertEqual(row["httpStatus"], 400, f"/api/v1/assess did not return 400 for {row['id']!r}")


if __name__ == "__main__":
    unittest.main()
