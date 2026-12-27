# SPDX-License-Identifier: Apache-2.0
"""v0.4.3 Cloudflare Edge Hardening Tests (ChatGPT Findings 1, 2, 3, 6).

Covers:
1. Strict CVSS v3.0/v3.1/v4.0 parser parity in `parseCvssEdge()` (missing every mandatory
   metric, duplicate mandatory & optional keys, unknown keys, invalid values, misplaced/
   duplicate prefixes & MT tokens, v4 `U:` case normalization, v3.0 vs v3.1 rounding, CBS).
2. Conservative repository telemetry in `inspectGithubRepoLight()` and Edge MT scoring
   (404, 403, 5xx, fetch exception/timeout, invalid slug, metadata-ok + tree-fail 500,
   truncated tree, empty tree, workflow-only repo, test-dir with only README/support files,
   and full workflow + substantive test-named code files + operator overrides).
3. Strict input validation in `runEdgeAssessment()` and `parseOptionalBool()` (invalid
   `exposure`, `mission_tier`/`mission`, `data`, booleans -> HTTP 400; omitted -> defaults).
4. Bounded streaming in `readJsonObject()` (oversized with Content-Length -> 413,
   oversized ReadableStream without Content-Length -> 413 with early stream cancel,
   spoofed small Content-Length -> 413, exact maxBytes boundary -> accepted, split UTF-8).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest

from delta_t.cvss import parse_cvss

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKER_PATH = REPO_ROOT / "cloudflare-companion" / "src" / "worker.mjs"


def _run_node(js_body: str) -> dict:
    script = f"""
import crypto from "node:crypto";
globalThis.crypto.subtle.timingSafeEqual = (a, b) => crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
import worker, {{
  parseCvssEdge,
  inspectGithubRepoLight,
  parseOptionalBool,
  readJsonObject,
  runEdgeAssessment,
}} from {json.dumps(WORKER_PATH.as_uri())};

{js_body}
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    return json.loads(lines[-1])


class TestV043EdgeHardening(unittest.TestCase):
    def setUp(self) -> None:
        if not shutil.which("node"):
            if os.environ.get("DELTA_T_REQUIRE_NODE") == "1":
                self.fail("node is required when DELTA_T_REQUIRE_NODE=1")
            self.skipTest("node not installed")

    def test_finding1_cvss_strict_parser_parity_missing_duplicates_unknown_and_normalization(self) -> None:
        v3_base = [
            ("AV", "N"), ("AC", "L"), ("PR", "N"), ("UI", "N"),
            ("S", "U"), ("C", "H"), ("I", "H"), ("A", "H"),
        ]
        v4_base = [
            ("AV", "N"), ("AC", "L"), ("AT", "N"), ("PR", "N"), ("UI", "N"),
            ("VC", "H"), ("VI", "H"), ("VA", "H"), ("SC", "N"), ("SI", "N"), ("SA", "N"),
        ]

        negative_vectors: list[str] = []
        # Missing each mandatory v3.1 and v3.0 base metric individually
        for prefix in ("CVSS:3.1", "CVSS:3.0"):
            for drop_idx in range(len(v3_base)):
                kept = [f"{k}:{v}" for i, (k, v) in enumerate(v3_base) if i != drop_idx]
                negative_vectors.append(f"{prefix}/" + "/".join(kept))
        # Missing each mandatory v4.0 base metric individually
        for drop_idx in range(len(v4_base)):
            kept = [f"{k}:{v}" for i, (k, v) in enumerate(v4_base) if i != drop_idx]
            negative_vectors.append("CVSS:4.0/" + "/".join(kept))

        v3_full = "CVSS:3.1/" + "/".join(f"{k}:{v}" for k, v in v3_base)
        v4_full = "CVSS:4.0/" + "/".join(f"{k}:{v}" for k, v in v4_base)
        negative_vectors.extend([
            # Duplicate mandatory & optional metrics (v3 & v4)
            f"{v3_full}/AV:L",
            f"{v3_full}/E:P/E:H",
            f"{v3_full}/RL:O/RL:W",
            f"{v3_full}/MAV:N/MAV:L",
            f"{v4_full}/VC:L",
            f"{v4_full}/E:A/E:P",
            f"{v4_full}/AU:Y/AU:N",
            f"{v4_full}/U:Green/U:Red",
            # Unknown keys & prototype property names
            f"{v3_full}/FOO:BAR",
            f"{v3_full}/AT:N",
            f"{v3_full}/constructor:X",
            f"{v4_full}/RL:O",
            f"{v4_full}/toString:X",
            # Invalid Temporal / Environmental / Supplemental values
            f"{v3_full}/E:A",
            f"{v3_full}/RL:Z",
            f"{v3_full}/RC:Z",
            f"{v3_full}/CR:Z",
            f"{v3_full}/MAV:Z",
            f"{v3_full}/MS:Z",
            f"{v4_full}/U:Blue",
            f"{v4_full}/AU:Z",
            f"{v4_full}/MSI:Z",
            f"{v4_full}/E:H",
            # Empty segments, leading/trailing slashes, MT token abuse, misplaced/unknown prefixes
            "CVSS:3.1/AV:N//AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            f"{v3_full}/",
            f"/{v3_full}",
            f"{v3_full}/MT:3/MT:4",
            "CVSS:3.1/MT:4/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            f"{v3_full}/MT:0",
            f"{v3_full}/MT:6",
            "MT:4",
            "AV:N/CVSS:3.1/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            f"CVSS:3.1/{v3_full}",
            "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
            "CVSS:3.2/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:4/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "CBS:10.1",
            "-0.5",
            "",
        ])

        # Positive vectors testing U: case normalization, v3.0 vs v3.1 rounding, and CBS compat
        positive_vectors = [
            f"{v4_full}/U:clear",
            f"{v4_full}/U:GREEN",
            f"{v4_full}/u:AmBeR",
            f"{v4_full}/u:red",
            f"{v4_full}/u:x",
            "CVSS:3.0/AV:A/AC:H/PR:L/UI:R/S:C/C:H/I:L/A:L/MS:C/MC:H/MI:H/MA:H/CR:H/IR:H/AR:H",
            "CVSS:3.1/AV:A/AC:H/PR:L/UI:R/S:C/C:H/I:L/A:L/MS:C/MC:H/MI:H/MA:H/CR:H/IR:H/AR:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C",
            "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MT:4",
            "8.8",
            "8.85",
            "0.0",
            "10.0",
            "CBS:8.8",
            "CVSS:3.1/CBS:8.8",
            "CVSS:3.0/CBS:7.5/MT:3",
            "CVSS:4.0/CBS:9.1/MT:4",
        ]

        for vec in negative_vectors:
            with self.subTest(phase="python-neg", vec=vec):
                with self.assertRaises(ValueError, msg=f"Python accepted {vec!r}"):
                    parse_cvss(vec)

        py_pos = {vec: parse_cvss(vec) for vec in positive_vectors}

        res = _run_node(f"""
const neg = {json.dumps(negative_vectors)};
const negOut = neg.map(v => {{
  try {{
    parseCvssEdge(v);
    return {{ vec: v, threw: false }};
  }} catch (e) {{
    return {{ vec: v, threw: true, err: String(e.message || e) }};
  }}
}});
const pos = {json.dumps(positive_vectors)};
const posOut = pos.map(v => {{
  const p = parseCvssEdge(v);
  return {{
    vec: v,
    version: p.version,
    raw: p.raw,
    base_score: p.base_score,
    effective_score: p.effective_score,
    existing_mt: p.existing_mt ?? null,
    metrics: p.metrics,
  }};
}});
console.log(JSON.stringify({{ negOut, posOut }}));
""")

        for row in res["negOut"]:
            with self.subTest(phase="edge-neg", vec=row["vec"]):
                self.assertTrue(row["threw"], f"parseCvssEdge unexpectedly accepted {row['vec']!r}")

        for row in res["posOut"]:
            vec = row["vec"]
            py = py_pos[vec]
            with self.subTest(phase="edge-pos", vec=vec):
                self.assertEqual(row["version"], py.version)
                expected_base = py.effective_score if py.version == "4.0" else py.base_score
                self.assertEqual(row["base_score"], expected_base)
                self.assertEqual(row["effective_score"], py.effective_score)
                self.assertEqual(row["existing_mt"], py.existing_mt)
                if py.canonical_vector is not None:
                    self.assertEqual(row["raw"], py.canonical_vector)

        # Spot-check v4.0 U: case normalization and v3.0 vs v3.1 environmental score difference
        pos_map = {r["vec"]: r for r in res["posOut"]}
        self.assertTrue(pos_map[f"{v4_full}/U:clear"]["raw"].endswith("/U:Clear"))
        self.assertTrue(pos_map[f"{v4_full}/U:GREEN"]["raw"].endswith("/U:Green"))
        self.assertTrue(pos_map[f"{v4_full}/u:AmBeR"]["raw"].endswith("/U:Amber"))
        self.assertTrue(pos_map[f"{v4_full}/u:red"]["raw"].endswith("/U:Red"))
        self.assertTrue(pos_map[f"{v4_full}/u:x"]["raw"].endswith("/U:X"))
        self.assertEqual(
            pos_map["CVSS:3.0/AV:A/AC:H/PR:L/UI:R/S:C/C:H/I:L/A:L/MS:C/MC:H/MI:H/MA:H/CR:H/IR:H/AR:H"]["effective_score"],
            7.6,
        )
        self.assertEqual(
            pos_map["CVSS:3.1/AV:A/AC:H/PR:L/UI:R/S:C/C:H/I:L/A:L/MS:C/MC:H/MI:H/MA:H/CR:H/IR:H/AR:H"]["effective_score"],
            7.7,
        )

    def test_finding2_conservative_github_telemetry_and_edge_mt_scoring(self) -> None:
        res = _run_node("""
const env = {
  APP_VERSION: "0.4.3",
  DB: { prepare: () => ({ bind() { return this; }, first: async () => null, all: async () => ({ results: [] }), run: async () => ({}) }) },
};
const baseParams = {
  repo: "acme/service",
  cwe: "CWE-89",
  cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  exposure: "internet",
  mission_tier: "prod",
  data: "standard",
};

async function runScenario(fetchImpl, extraParams = {}) {
  globalThis.fetch = fetchImpl;
  const repoTarget = extraParams.repo || baseParams.repo;
  const tel = await inspectGithubRepoLight(repoTarget, env);
  const assess = await runEdgeAssessment({ ...baseParams, ...extraParams }, env);
  return { tel, assess };
}

const metaOk = (extra = {}) => new Response(JSON.stringify({
  full_name: "acme/service",
  private: false,
  default_branch: "main",
  stargazers_count: 10,
  forks_count: 2,
  ...extra,
}), { status: 200 });

const treeResp = (paths, truncated = false) => new Response(JSON.stringify({
  truncated,
  tree: paths.map(p => typeof p === "string" ? { path: p, type: "blob" } : p),
}), { status: 200 });

const out = {};
// 1. GitHub 404
out.gh404 = await runScenario(async () => new Response("{}", { status: 404 }));
// 2. GitHub 403 rate-limit
out.gh403 = await runScenario(async () => new Response("{}", { status: 403 }));
// 3. GitHub 503 error
out.gh503 = await runScenario(async () => new Response("{}", { status: 503 }));
// 4. Fetch exception / timeout
out.timeout = await runScenario(async () => { throw new DOMException("Timed out", "TimeoutError"); });
// 5. Invalid slug (must not call fetch at all)
let invalidFetchCalls = 0;
out.invalidSlug = await runScenario(async () => { invalidFetchCalls += 1; return metaOk(); }, { repo: "../evil" });
out.invalidFetchCalls = invalidFetchCalls;
// 6. Metadata OK + Tree 500
out.metaOkTree500 = await runScenario(async (url) => {
  if (String(url).includes("/git/trees/")) return new Response("{}", { status: 500 });
  return metaOk();
});
// 7. Truncated tree (even with workflows + real test files!)
out.truncatedTree = await runScenario(async (url) => {
  if (String(url).includes("/git/trees/")) {
    return treeResp([".github/workflows/ci.yml", "tests/test_auth.py", "wrangler.toml"], true);
  }
  return metaOk();
});
// 8. Empty tree
out.emptyTree = await runScenario(async (url) => {
  if (String(url).includes("/git/trees/")) return treeResp([], false);
  return metaOk();
});
// 9. Workflow-only repo (no test files)
out.workflowOnly = await runScenario(async (url) => {
  if (String(url).includes("/git/trees/")) {
    return treeResp([".github/workflows/ci.yml", "src/app.py", "wrangler.toml"], false);
  }
  return metaOk();
});
// 10. Test-dir with only README.md, __init__.py, conftest.py, helpers/utils/fixtures, and non-prod docs/node_modules tests
out.testDirSupportOnly = await runScenario(async (url) => {
  if (String(url).includes("/git/trees/")) {
    return treeResp([
      ".github/workflows/ci.yml",
      { path: "tests", type: "tree" },
      "tests/README.md",
      "tests/__init__.py",
      "tests/conftest.py",
      "tests/helpers.py",
      "tests/utils.ts",
      "tests/fixtures.js",
      "tests/non_test_named.py",
      "docs/test_example.py",
      "fixtures/test_stub.py",
      "node_modules/pkg/index.test.js",
    ], false);
  }
  return metaOk();
});
// 11. Full workflow + substantive test-named file + wrangler.toml/nginx.conf -> conservative MT:3 (NOT 4 or 5!)
out.fullWorkflowAndTests = await runScenario(async (url) => {
  if (String(url).includes("/git/trees/")) {
    return treeResp([
      ".github/workflows/ci.yml",
      "tests/test_auth.py",
      "wrangler.toml",
      "nginx.conf",
    ], false);
  }
  return metaOk();
});
// 12. Operator overrides (waf=true and explicit mt=5) on full repo
out.fullWithWaf = await runScenario(async (url) => {
  if (String(url).includes("/git/trees/")) {
    return treeResp([".github/workflows/ci.yml", "src/auth.test.ts"], false);
  }
  return metaOk();
}, { waf: "true" });
out.explicitMt = await runScenario(async () => new Response("{}", { status: 404 }), { mt: 5 });

// 13. Multi-language substantive test filename matching
const langs = [
  "pkg/auth_test.go",
  "src/lib_test.rs",
  "src/app.test.tsx",
  "src/util.spec.mjs",
  "src/test/java/AuthTest.java",
  "src/test/kotlin/AuthTest.kt",
  "Tests/AuthTest.cs",
];
out.langMatches = {};
for (const path of langs) {
  globalThis.fetch = async (url) => String(url).includes("/git/trees/")
    ? treeResp([".github/workflows/ci.yml", path], false)
    : metaOk();
  const tel = await inspectGithubRepoLight("acme/service", env);
  out.langMatches[path] = tel.has_test_files;
}

console.log(JSON.stringify(out));
""")

        # 1-5: Failed / unavailable / invalid slug lookups NEVER award any positive capability
        for key, expected_status in (
            ("gh404", "unavailable"),
            ("gh403", "failed"),
            ("gh503", "failed"),
            ("timeout", "failed"),
            ("invalidSlug", "unavailable"),
        ):
            with self.subTest(scenario=key):
                tel = res[key]["tel"]
                assess = res[key]["assess"]
                self.assertEqual(tel["visibility"], "unknown")
                self.assertEqual(tel["confidence"], "low")
                self.assertEqual(tel["inspection_status"], expected_status)
                self.assertIsNone(tel["stars"])
                self.assertIsNone(tel["forks"])
                self.assertFalse(tel["has_ci"])
                self.assertFalse(tel["has_ci_workflows"])
                self.assertFalse(tel["has_ci_test_execution"])
                self.assertFalse(tel["has_tests"])
                self.assertFalse(tel["has_test_files"])
                self.assertFalse(tel["has_guard"])
                self.assertFalse(tel["tree_truncated"])
                self.assertEqual(assess["mitigation_tempo"]["score"], 2)
                self.assertEqual(assess["telemetry_confidence"], "low")
                self.assertEqual(assess["delta_t"]["telemetry_confidence"], "low")
                self.assertEqual(assess["standalone_mitigation_tempo"]["evidence_provenance"], "static_analysis")
        self.assertEqual(res["invalidFetchCalls"], 0)

        # 6. Metadata OK + Tree 500 -> partial, low confidence, no capabilities, MT:2
        t6 = res["metaOkTree500"]["tel"]
        a6 = res["metaOkTree500"]["assess"]
        self.assertEqual(t6["visibility"], "public")
        self.assertEqual(t6["confidence"], "low")
        self.assertEqual(t6["inspection_status"], "partial")
        self.assertFalse(t6["has_ci"])
        self.assertFalse(t6["has_tests"])
        self.assertFalse(t6["has_guard"])
        self.assertEqual(a6["mitigation_tempo"]["score"], 2)

        # 7. Truncated tree -> tree_truncated=True, confidence capped at medium (NEVER high), MT:2
        t7 = res["truncatedTree"]["tel"]
        a7 = res["truncatedTree"]["assess"]
        self.assertTrue(t7["tree_truncated"])
        self.assertEqual(t7["confidence"], "medium")
        self.assertEqual(t7["inspection_status"], "truncated")
        self.assertEqual(a7["repo_inspection"]["tree_truncated"], True)
        self.assertEqual(a7["repo_inspection"]["confidence"], "medium")
        self.assertEqual(a7["mitigation_tempo"]["score"], 2)

        # 8. Empty tree -> ok, high confidence, MT:2
        t8 = res["emptyTree"]["tel"]
        self.assertEqual(t8["confidence"], "high")
        self.assertEqual(t8["inspection_status"], "ok")
        self.assertFalse(t8["has_ci_workflows"])
        self.assertFalse(t8["has_test_files"])
        self.assertEqual(res["emptyTree"]["assess"]["mitigation_tempo"]["score"], 2)

        # 9. Workflow-only repo -> has_ci_workflows=True, has_ci_test_execution=False, has_test_files=False, MT:2
        t9 = res["workflowOnly"]["tel"]
        self.assertTrue(t9["has_ci_workflows"])
        self.assertFalse(t9["has_ci_test_execution"])
        self.assertFalse(t9["has_ci"])
        self.assertFalse(t9["has_test_files"])
        self.assertFalse(t9["has_guard"])
        self.assertEqual(res["workflowOnly"]["assess"]["mitigation_tempo"]["score"], 2)

        # 10. Test-dir with only README / __init__.py / conftest.py / helpers / utils / fixtures -> MT:2
        t10 = res["testDirSupportOnly"]["tel"]
        self.assertTrue(t10["has_ci_workflows"])
        self.assertFalse(t10["has_test_files"])
        self.assertFalse(t10["has_tests"])
        self.assertEqual(res["testDirSupportOnly"]["assess"]["mitigation_tempo"]["score"], 2)

        # 11. Full workflow + substantive test-named code files -> conservative MT:3 (NEVER 4/5!)
        t11 = res["fullWorkflowAndTests"]["tel"]
        a11 = res["fullWorkflowAndTests"]["assess"]
        self.assertTrue(t11["has_ci_workflows"])
        self.assertFalse(t11["has_ci_test_execution"])
        self.assertTrue(t11["has_test_files"])
        self.assertFalse(t11["has_tests"])
        self.assertFalse(t11["has_guard"])
        self.assertEqual(t11["confidence"], "high")
        self.assertEqual(a11["mitigation_tempo"]["score"], 3)
        self.assertEqual(a11["standalone_mitigation_tempo"]["score"], 3)
        self.assertEqual(a11["standalone_mitigation_tempo"]["evidence_provenance"], "static_analysis")
        self.assertEqual(a11["repo_inspection"]["has_ci_workflows"], True)
        self.assertEqual(a11["repo_inspection"]["has_test_files"], True)

        # 12. Operator overrides: waf=true & explicit mt=5 set operator_asserted provenance
        self.assertEqual(res["fullWithWaf"]["assess"]["mitigation_tempo"]["score"], 4)
        self.assertEqual(res["fullWithWaf"]["assess"]["standalone_mitigation_tempo"]["evidence_provenance"], "operator_asserted")
        self.assertEqual(res["explicitMt"]["assess"]["mitigation_tempo"]["score"], 5)
        self.assertEqual(res["explicitMt"]["assess"]["standalone_mitigation_tempo"]["evidence_provenance"], "operator_asserted")

        # 13. All multi-language test filenames recognized
        for path, matched in res["langMatches"].items():
            self.assertTrue(matched, f"Expected substantive test filename match for {path!r}")

    def test_finding3_strict_input_validation_and_parse_optional_bool(self) -> None:
        res = _run_node("""
globalThis.fetch = async () => new Response("{}", { status: 404 });
const env = {
  APP_VERSION: "0.4.3",
  DB: { prepare: () => ({ bind() { return this; }, first: async () => null, all: async () => ({ results: [] }), run: async () => ({}) }) },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };

const badGetUrls = [
  "https://deltat.dev/api/v1/assess?repo=a/b&cvss=8.8&exposure=public",
  "https://deltat.dev/api/v1/assess?repo=a/b&cvss=8.8&mission_tier=staging",
  "https://deltat.dev/api/v1/assess?repo=a/b&cvss=8.8&mission=staging",
  "https://deltat.dev/api/v1/assess?repo=a/b&cvss=8.8&data=regulared",
  "https://deltat.dev/api/v1/assess?repo=a/b&cvss=8.8&kev=maybe",
  "https://deltat.dev/api/v1/assess?repo=a/b&cvss=8.8&in_kev=maybe",
  "https://deltat.dev/api/v1/assess?repo=a/b&cvss=8.8&poc=2",
  "https://deltat.dev/api/v1/assess?repo=a/b&cvss=8.8&has_poc=2",
  "https://deltat.dev/api/v1/assess?repo=a/b&cvss=8.8&waf=yep",
  "https://deltat.dev/api/v1/assess?repo=a/b&cvss=8.8&kev_ransomware=nah",
  "https://deltat.dev/badge/vercel/next.js/CVE-2025-29927.svg?exposure=bogus",
];
const getStatuses = [];
for (const u of badGetUrls) {
  const r = await worker.fetch(new Request(u), env, ctx);
  getStatuses.push({ url: u, status: r.status });
}

const badPostPayloads = [
  { repo: "a/b", cvss: "8.8", exposure: 123 },
  { repo: "a/b", cvss: "8.8", mission_tier: true },
  { repo: "a/b", cvss: "8.8", data: "regulared" },
  { repo: "a/b", cvss: "8.8", kev: 123 },
  { repo: "a/b", cvss: "8.8", poc: 2 },
  { repo: "a/b", cvss: "8.8", waf: "yep" },
  { repo: "a/b", cvss: "8.8", kev_ransomware: "nah" },
  { repo: "a/b", cvss: "8.8", mt: true },
  { repo: "a/b", cvss: "8.8", epss: false },
];
const postStatuses = [];
for (const body of badPostPayloads) {
  const r = await worker.fetch(new Request("https://deltat.dev/api/v1/assess", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  }), env, ctx);
  postStatuses.push({ body, status: r.status });
}

// Omitted & empty fields MUST still use exact defaults and return 200
const omitResp = await worker.fetch(new Request("https://deltat.dev/api/v1/assess", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    repo: "a/b",
    cwe: "CWE-89",
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    exposure: "",
    mission_tier: null,
    data: "",
    kev: "",
    poc: null,
    waf: "",
    kev_ransomware: "",
    ssvc_role: "deployer",
  }),
}), env, ctx);
const omitBody = await omitResp.json();

// Unit checks on parseOptionalBool
const boolChecks = {
  undef: parseOptionalBool(undefined, "f") === undefined,
  nul: parseOptionalBool(null, "f") === undefined,
  empty: parseOptionalBool("", "f") === undefined,
  ws: parseOptionalBool("   ", "f") === undefined,
  bTrue: parseOptionalBool(true, "f") === true,
  bFalse: parseOptionalBool(false, "f") === false,
  sTrue: parseOptionalBool("TRUE", "f") === true,
  sOne: parseOptionalBool("1", "f") === true,
  sYes: parseOptionalBool("yes", "f") === true,
  sFalse: parseOptionalBool("False", "f") === false,
  sZero: parseOptionalBool("0", "f") === false,
  sNo: parseOptionalBool("no", "f") === false,
};
const boolErrors = [];
for (const bad of ["maybe", "yep", "2", 123, 0, 1, {}, []]) {
  try {
    parseOptionalBool(bad, "test_flag");
    boolErrors.push({ bad, threw: false });
  } catch (e) {
    boolErrors.push({ bad, threw: true, hasField: String(e.message).includes("test_flag") });
  }
}

console.log(JSON.stringify({
  getStatuses,
  postStatuses,
  omitStatus: omitResp.status,
  omitBody,
  boolChecks,
  boolErrors,
}));
""")

        for item in res["getStatuses"]:
            with self.subTest(get=item["url"]):
                self.assertEqual(item["status"], 400)
        for item in res["postStatuses"]:
            with self.subTest(post=item["body"]):
                self.assertEqual(item["status"], 400)

        # Verify exact defaults when fields are omitted/empty
        self.assertEqual(res["omitStatus"], 200)
        omit = res["omitBody"]
        # Default exposure="internet" -> Deployer exposure="open"; default mission_tier="prod" -> C=4, mef_support_crippled
        self.assertEqual(omit["carver_v"]["axes"]["C"], 4)
        self.assertEqual(omit["carver_v"]["ssvc_decision_tree"]["exposure"], "open")
        self.assertEqual(omit["carver_v"]["ssvc_decision_tree"]["mission_impact"], "mef_support_crippled")
        self.assertEqual(omit["mitigation_tempo"]["score"], 2)

        for k, v in res["boolChecks"].items():
            self.assertTrue(v, f"parseOptionalBool check failed: {k}")
        for err in res["boolErrors"]:
            self.assertTrue(err["threw"], f"parseOptionalBool accepted {err['bad']!r}")
            self.assertTrue(err["hasField"], f"Error message missing field name for {err['bad']!r}")

    def test_finding6_read_json_object_bounded_streaming_and_early_cancel(self) -> None:
        res = _run_node("""
globalThis.fetch = async () => new Response("{}", { status: 404 });
const env = {
  APP_VERSION: "0.4.3",
  DB: { prepare: () => ({ bind() { return this; }, first: async () => null, all: async () => ({ results: [] }), run: async () => ({}) }) },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };

const enc = new TextEncoder();

// 1. Oversized JSON WITH Content-Length -> fast-reject 413 without reading stream
let clStreamRead = false;
const clStream = new ReadableStream({
  pull(controller) {
    clStreamRead = true;
    controller.enqueue(enc.encode('{"pad":"' + "a".repeat(200) + '"}'));
    controller.close();
  },
}, { highWaterMark: 0 });
const clReq = new Request("https://deltat.dev/api/v1/assess", {
  method: "POST",
  headers: { "Content-Type": "application/json", "Content-Length": "5000" },
  body: clStream,
  duplex: "half",
});
const clRes = await readJsonObject(clReq, 1024);

// 2. Oversized streaming ReadableStream WITHOUT Content-Length -> 413 + early cancel
let emittedChunks = 0;
let cancelled = false;
const totalChunks = 50;
const chunkBytes = enc.encode("x".repeat(512));
const streamNoCl = new ReadableStream({
  start() {},
  pull(controller) {
    if (emittedChunks === 0) {
      emittedChunks += 1;
      controller.enqueue(enc.encode('{"pad":"'));
      return;
    }
    if (emittedChunks < totalChunks) {
      emittedChunks += 1;
      controller.enqueue(chunkBytes);
      return;
    }
    controller.enqueue(enc.encode('"}'));
    controller.close();
  },
  cancel() {
    cancelled = true;
  },
}, { highWaterMark: 0 });
const noClReq = new Request("https://deltat.dev/api/v1/assess", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: streamNoCl,
  duplex: "half",
});
const noClRes = await readJsonObject(noClReq, 2048);

// 3. Spoofed small Content-Length header on an oversized streaming body via /api/v1/telemetry (4096 max)
let spoofEmitted = 0;
let spoofCancelled = false;
const spoofStream = new ReadableStream({
  pull(controller) {
    if (spoofEmitted === 0) {
      spoofEmitted += 1;
      controller.enqueue(enc.encode('{"cwe_id":"CWE-89","pad":"'));
      return;
    }
    if (spoofEmitted < 40) {
      spoofEmitted += 1;
      controller.enqueue(enc.encode("y".repeat(512)));
      return;
    }
    controller.enqueue(enc.encode('"}'));
    controller.close();
  },
  cancel() {
    spoofCancelled = true;
  },
}, { highWaterMark: 0 });
const spoofReq = new Request("https://deltat.dev/api/v1/telemetry", {
  method: "POST",
  headers: { "Content-Type": "application/json", "Content-Length": "64" },
  body: spoofStream,
  duplex: "half",
});
const spoofHttpResp = await worker.fetch(spoofReq, env, ctx);

// 4. Exact maxBytes boundary accepted; maxBytes + 1 rejected
const maxB = 128;
const prefix = '{"k":"';
const suffix = '"}';
const exactPayload = prefix + "z".repeat(maxB - prefix.length - suffix.length) + suffix;
const overPayload = prefix + "z".repeat(maxB - prefix.length - suffix.length + 1) + suffix;
const exactRes = await readJsonObject(new Request("https://deltat.dev/api/v1/assess", {
  method: "POST",
  body: exactPayload,
}), maxB);
const overRes = await readJsonObject(new Request("https://deltat.dev/api/v1/assess", {
  method: "POST",
  body: overPayload,
}), maxB);

// 5. Multi-byte UTF-8 split across chunks inside maxBytes
const utf8Full = enc.encode('{"note":"Δt — 日本語"}');
const splitIdx = utf8Full.indexOf(0xe6) + 1; // intentionally cut in the middle of a 3-byte UTF-8 char
const utf8Stream = new ReadableStream({
  start(controller) {
    controller.enqueue(utf8Full.slice(0, splitIdx));
    controller.enqueue(utf8Full.slice(splitIdx));
    controller.close();
  },
});
const utf8Res = await readJsonObject(new Request("https://deltat.dev/api/v1/assess", {
  method: "POST",
  body: utf8Stream,
  duplex: "half",
}), utf8Full.byteLength);

console.log(JSON.stringify({
  clRes,
  clStreamRead,
  noClRes,
  emittedChunks,
  cancelled,
  spoofStatus: spoofHttpResp.status,
  spoofEmitted,
  spoofCancelled,
  exactByteLen: enc.encode(exactPayload).byteLength,
  exactRes,
  overByteLen: enc.encode(overPayload).byteLength,
  overRes,
  utf8Res,
}));
""")

        # 1. Content-Length fast-reject
        self.assertFalse(res["clRes"]["ok"])
        self.assertEqual(res["clRes"]["status"], 413)
        self.assertFalse(res["clStreamRead"])

        # 2. Unannounced oversized stream aborts early and cancels stream
        self.assertFalse(res["noClRes"]["ok"])
        self.assertEqual(res["noClRes"]["status"], 413)
        self.assertTrue(res["cancelled"])
        # 2048 byte limit -> ~5 chunks of 512 bytes (plus 8-byte prefix) triggers abort far before 50 chunks!
        self.assertLess(res["emittedChunks"], 10)

        # 3. Spoofed small Content-Length on /api/v1/telemetry aborts early with 413
        self.assertEqual(res["spoofStatus"], 413)
        self.assertTrue(res["spoofCancelled"])
        self.assertLess(res["spoofEmitted"], 15)

        # 4. Exact maxBytes boundary accepted, maxBytes + 1 rejected with 413
        self.assertEqual(res["exactByteLen"], 128)
        self.assertTrue(res["exactRes"]["ok"])
        self.assertEqual(len(res["exactRes"]["data"]["k"]), 120)
        self.assertEqual(res["overByteLen"], 129)
        self.assertFalse(res["overRes"]["ok"])
        self.assertEqual(res["overRes"]["status"], 413)

        # 5. Split multi-byte UTF-8 decoded cleanly at exact byte boundary
        self.assertTrue(res["utf8Res"]["ok"])
        self.assertEqual(res["utf8Res"]["data"]["note"], "Δt — 日本語")


if __name__ == "__main__":
    unittest.main()
