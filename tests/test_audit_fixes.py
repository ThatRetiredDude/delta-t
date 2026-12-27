# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the 0.3.0 repo audit fixes (PoC floor, archetype parity, CLI flags, action outputs, schema, wiki, Worker CVSS4)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

from delta_t.calculator import assess_vulnerability
from delta_t.cli import build_parser
from delta_t.code_inspector import inspect_local_codebase, inspect_remote_tree_paths
from delta_t.cvss import parse_cvss
from delta_t.fusion import FusionLedger

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestAuditFixes(unittest.TestCase):
    def test_poc_does_not_overinflate_low_friction_cvss4(self) -> None:
        v4_low = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
        res = assess_vulnerability(
            repo_target=str(REPO_ROOT),
            cwe="CWE-79",
            cvss=v4_low,
            has_poc=True,
            offline=True,
        )
        self.assertEqual(res.cvss.base_score, 2.1)
        self.assertLessEqual(res.carver_v.vulnerability, 3)

        # High-impact unauthenticated PoC without AC:H/AT:P/UI friction still reaches V=5
        v4_crit = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        res_crit = assess_vulnerability(
            repo_target=str(REPO_ROOT),
            cwe="CWE-78",
            cvss=v4_crit,
            has_poc=True,
            offline=True,
        )
        self.assertEqual(res_crit.carver_v.vulnerability, 5)

    def test_local_and_remote_archetype_parity(self) -> None:
        cases = [
            ("go.mod", "module example.com/lib\n\ngo 1.22\n", "library"),
            ("setup.py", "from setuptools import setup\nsetup(name='demo')\n", "library"),
            ("Gemfile", "source 'https://rubygems.org'\ngem 'rack'\n", "library"),
            ("composer.json", '{"name": "acme/demo"}\n', "library"),
            ("pom.xml", "<project><artifactId>demo</artifactId></project>\n", "library"),
            ("Package.swift", "// swift-tools-version:5.9\n", "library"),
            ("demo.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n", "library"),
            ("action.yml", "name: Demo\nruns:\n  using: composite\n  steps: []\n", "infra"),
        ]
        with tempfile.TemporaryDirectory() as td:
            for fname, content, expected in cases:
                d = Path(td) / fname.replace(".", "_")
                d.mkdir()
                (d / fname).write_text(content, encoding="utf-8")
                local_arch = inspect_local_codebase(d).detected_archetype
                remote_arch = inspect_remote_tree_paths([fname]).detected_archetype
                self.assertEqual(local_arch, expected, f"local archetype mismatch for {fname}")
                self.assertEqual(remote_arch, expected, f"remote archetype mismatch for {fname}")

    def test_cli_no_waf_and_ingest_intel_flags(self) -> None:
        parser = build_parser()
        a_none = parser.parse_args(["assess", "--repo", ".", "--cwe", "CWE-89", "--cvss", "8.8"])
        self.assertIsNone(a_none.waf)
        a_yes = parser.parse_args(["assess", "--repo", ".", "--cwe", "CWE-89", "--cvss", "8.8", "--waf"])
        self.assertIs(a_yes.waf, True)
        a_no = parser.parse_args(["assess", "--repo", ".", "--cwe", "CWE-89", "--cvss", "8.8", "--no-waf"])
        self.assertIs(a_no.waf, False)

        b_no = parser.parse_args(["batch", "--repo", ".", "--from", "r.json", "--no-waf"])
        self.assertIs(b_no.waf, False)

        i_args = parser.parse_args([
            "ingest", "--repo", ".", "--cwe", "CWE-89", "--cvss", "8.8",
            "--no-waf", "--kev-file", "/tmp/kev.json", "--intel-mirror", "https://example.workers.dev",
        ])
        self.assertIs(i_args.waf, False)
        self.assertEqual(i_args.kev_file, "/tmp/kev.json")
        self.assertEqual(i_args.intel_mirror, "https://example.workers.dev")

    def test_fusion_report_keys_documented_in_schema(self) -> None:
        schema = json.loads((REPO_ROOT / "schemas" / "carver-v-1.0.schema.json").read_text(encoding="utf-8"))
        self.assertIn("fusion", schema["properties"])
        with tempfile.TemporaryDirectory() as td:
            rep_dir = Path(td) / "reports"
            with FusionLedger(Path(td) / "fusion.db") as ledger:
                ledger.ingest_submission(
                    repo_target=str(REPO_ROOT),
                    cwe="CWE-601",
                    cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    company="acme",
                    app="web",
                    surface="/login",
                    report_dir=rep_dir,
                    offline=True,
                )
            v1_doc = json.loads((rep_dir / "SUB-0001.v1.json").read_text(encoding="utf-8"))
            self.assertEqual(set(v1_doc.keys()) - set(schema["properties"].keys()), set())

    def test_action_yml_batch_outputs_and_intel_mirror(self) -> None:
        act = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn("intel-mirror:", act)
        self.assertIn("INPUT_INTEL_MIRROR", act)
        self.assertIn('python3 -S "${GITHUB_ACTION_PATH}/scripts/run_action.py"', act)
        runner = (REPO_ROOT / "scripts" / "run_action.py").read_text(encoding="utf-8")
        # Ensure batch branch writes GITHUB_OUTPUT before sys.exit(0)
        batch_start = runner.index("if scanner_report:")
        batch_end = runner.index("sys.exit(0)", batch_start)
        batch_block = runner[batch_start:batch_end]
        self.assertIn('os.environ.get("GITHUB_OUTPUT")', batch_block)
        self.assertIn('"sarif_path": sarif_resolved', batch_block)
        self.assertIn('"json_path": str(json_path)', batch_block)

    def test_docs_spec_and_wiki_links(self) -> None:
        from delta_t._version import __version__
        spec_head = "\n".join((REPO_ROOT / "SPEC.md").read_text(encoding="utf-8").splitlines()[:10])
        self.assertIn(__version__, spec_head)
        for md_file in sorted((REPO_ROOT / "docs" / "wiki").glob("*.md")):
            text = md_file.read_text(encoding="utf-8")
            for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", text):
                target = m.group(1).split("#")[0].strip()
                if not target or target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (md_file.parent / target).resolve()
                self.assertTrue(resolved.exists(), f"Broken link in {md_file.name}: {target}")

    def test_cloudflare_worker_cvss4_exact_parity(self) -> None:
        if not shutil.which("node"):
            if os.environ.get("DELTA_T_REQUIRE_NODE") == "1":
                self.fail("node is required when DELTA_T_REQUIRE_NODE=1")
            self.skipTest("node not installed")
        vectors = [
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
            "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:H/VI:L/VA:N/SC:H/SI:H/SA:N",
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
        ]
        script = f"""
import * as data from './cloudflare-companion/src/engine_data.mjs';
import fs from 'node:fs';
const src = fs.readFileSync('./cloudflare-companion/src/worker.mjs', 'utf8');
const mFn1 = src.match(/function cvss4Metric\\([\\s\\S]*?\\n\\}}/)[0];
const mFn2 = src.match(/function computeCvss4Edge\\([\\s\\S]*?\\n\\}}/)[0];
const build = new Function('CVSS4_LOOKUP','CVSS4_MAX_COMPOSED','CVSS4_MAX_SEVERITY','CVSS4_LEVELS', mFn1 + '\\n' + mFn2 + '\\nreturn computeCvss4Edge;');
const computeCvss4Edge = build(data.CVSS4_LOOKUP, data.CVSS4_MAX_COMPOSED, data.CVSS4_MAX_SEVERITY, data.CVSS4_LEVELS);
const vecs = {json.dumps(vectors)};
const out = vecs.map(v => {{
  const m = {{}};
  for (const seg of v.split('/').slice(1)) {{
    const [k, val] = seg.split(':');
    m[k] = val;
  }}
  return computeCvss4Edge(m).score;
}});
console.log(JSON.stringify(out));
"""
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", script],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        js_scores = json.loads(proc.stdout.strip())
        for vec, js_sc in zip(vectors, js_scores, strict=True):
            py_sc = parse_cvss(vec).base_score
            self.assertEqual(js_sc, py_sc, f"CVSS 4.0 mismatch on {vec}: js={js_sc} vs py={py_sc}")


if __name__ == "__main__":
    unittest.main()
