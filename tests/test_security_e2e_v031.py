# SPDX-License-Identifier: Apache-2.0
"""End-to-end security regression tests for v0.3.1 hardening (E2E-PY/WEB/CI)."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from delta_t import fusion, html_report, intel

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKER_PATH = REPO_ROOT / "cloudflare-companion" / "src" / "worker.mjs"
HOME_UI_PATH = REPO_ROOT / "cloudflare-companion" / "src" / "ui" / "home.mjs"
TRIAGE_UI_PATH = REPO_ROOT / "cloudflare-companion" / "src" / "ui" / "triage.mjs"
DOCS_UI_PATH = REPO_ROOT / "cloudflare-companion" / "src" / "ui" / "docs.mjs"
ACTION_YML_PATH = REPO_ROOT / "action.yml"
CI_YML_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
RELEASE_YML_PATH = REPO_ROOT / ".github" / "workflows" / "release.yml"
SYNC_WIKI_PATH = REPO_ROOT / "scripts" / "sync_github_wiki.py"


def _extract_action_python() -> str:
    """Extract the embedded python3 heredoc from action.yml."""
    raw = ACTION_YML_PATH.read_text(encoding="utf-8")
    m = re.search(r"python3 - <<'PYEOF'\n(.*?)\n\s*PYEOF", raw, re.DOTALL)
    if not m:
        raise AssertionError("Could not locate embedded Python script in action.yml")
    lines = m.group(1).splitlines()
    min_indent = min((len(ln) - len(ln.lstrip(" ")) for ln in lines if ln.strip()), default=0)
    return "\n".join(ln[min_indent:] if len(ln) >= min_indent else ln for ln in lines)


def _run_node_harness(js_body: str) -> dict:
    script = f"""
import crypto from "node:crypto";
globalThis.crypto.subtle.timingSafeEqual = (a, b) => crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
import worker from {json.dumps(WORKER_PATH.as_uri())};
import {{ renderHomePage }} from {json.dumps(HOME_UI_PATH.as_uri())};
import {{ renderTriagePage }} from {json.dumps(TRIAGE_UI_PATH.as_uri())};
import {{ renderDocsPage }} from {json.dumps(DOCS_UI_PATH.as_uri())};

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


def _can_create_symlinks(base_dir: Path) -> bool:
    probe_target = base_dir / "_sym_probe_target"
    probe_link = base_dir / "_sym_probe_link"
    probe_target.mkdir(exist_ok=True)
    try:
        os.symlink(probe_target, probe_link)
        probe_link.unlink()
        return True
    except (OSError, NotImplementedError):
        return False


class TestPythonCoreV031Security(unittest.TestCase):
    def test_e2e_py01_macos_tmp_allowed_while_nested_symlink_blocked(self) -> None:
        # On POSIX (including macOS where /tmp -> /private/tmp), writing directly inside /tmp must succeed.
        if os.name == "posix" and Path("/tmp").is_dir():
            tmp_out = Path(f"/tmp/delta_t_v031_probe_{os.getpid()}.html")
            try:
                written = html_report.write_text_file_safe(tmp_out, "ok")
                self.assertEqual(written.read_text(encoding="utf-8"), "ok")
            finally:
                if tmp_out.exists():
                    tmp_out.unlink()

        # Nested user-created symlink directory MUST still be blocked everywhere symlinks are supported.
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            if not _can_create_symlinks(tdp):
                self.skipTest("symlinks unavailable in this environment")
            outside = tdp / "outside"
            outside.mkdir()
            sym = tdp / "sym_dir"
            os.symlink(outside, sym)
            with self.assertRaises(ValueError):
                html_report.write_text_file_safe(sym / "evil.html", "bad")
            with self.assertRaises(ValueError):
                html_report.write_text_file_safe(sym / "nested" / "evil.html", "bad")
            self.assertFalse((outside / "evil.html").exists())
            self.assertFalse((outside / "nested" / "evil.html").exists())

    def test_e2e_py02_fusion_writers_block_grandparent_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            if not _can_create_symlinks(tdp):
                self.skipTest("symlinks unavailable in this environment")
            outside = tdp / "gp_outside"
            outside.mkdir()
            gp_sym = tdp / "gp_sym"
            os.symlink(outside, gp_sym)

            with self.assertRaises(ValueError):
                fusion._safe_write_report_json(gp_sym / "reports", "SUB-0001.v1.json", {"ok": True})
            with self.assertRaises(ValueError):
                fusion._upsert_dotenv_values(gp_sym / "sub" / ".env", {"DELTA_T_LLM_MODEL": "gpt-4o-mini"})
            with self.assertRaises(ValueError):
                fusion.FusionLedger(gp_sym / "dbdir" / "fusion.db")

            self.assertFalse((outside / "reports").exists())
            self.assertFalse((outside / "sub").exists())
            self.assertFalse((outside / "dbdir").exists())

    def test_e2e_py03_ssrf_blocks_unspecified_alibaba_and_idna_fullwidth(self) -> None:
        blocked = [
            "http://0.0.0.0/",
            "http://[::]/",
            "http://100.100.100.200/latest/meta-data/",
            "http://169\uff0e254\uff0e169\uff0e254/latest/meta-data/",
            "http://metadata\uff0egoogle\uff0einternal/computeMetadata/v1/",
            "http://[::ffff:100.100.100.200]/",
            "http://[::ffff:0.0.0.0]/",
        ]
        for bad_url in blocked:
            with self.subTest(module="fusion", url=bad_url):
                with self.assertRaises(ValueError):
                    fusion._validate_http_url(bad_url)
            with self.subTest(module="intel", url=bad_url):
                with self.assertRaises(ValueError):
                    intel._validate_http_url(bad_url)

        # Legitimate HTTPS endpoints still pass cleanly
        self.assertEqual(fusion._validate_http_url("https://deltat.dev"), "https://deltat.dev")
        self.assertEqual(intel._validate_http_url("https://deltat.dev"), "https://deltat.dev")

    def test_e2e_py04_render_ledger_html_sanitizes_non_finite_svg_coords(self) -> None:
        ledger_snap = {
            "counts": {"total": 1, "active": 1, "escalated": 0},
            "submissions": [
                {
                    "submission_id": "SUB-NAN",
                    "target_repo": "demo/app",
                    "title": "NaN probe",
                    "cwe_id": "CWE-89",
                    "cvss_score": float("nan"),
                    "ssvc_decision": "ACT",
                    "ooda_status": "BEHIND",
                    "delta_t_human": "-2h",
                    "tau_d_minutes": float("nan"),
                    "tau_a_minutes": float("inf"),
                    "mt_score": 4,
                    "escalated": False,
                }
            ],
            "chains": [],
        }
        doc = html_report.render_ledger_html(ledger_snap)
        self.assertNotIn('cx="nan"', doc.lower())
        self.assertNotIn('cy="nan"', doc.lower())
        self.assertNotIn('cx="inf"', doc.lower())
        self.assertNotIn('cy="inf"', doc.lower())
        self.assertIn("<circle ", doc)


class TestEdgeCompanionV031Security(unittest.TestCase):
    def setUp(self) -> None:
        if not shutil.which("node"):
            if os.environ.get("DELTA_T_REQUIRE_NODE") == "1":
                self.fail("node is required when DELTA_T_REQUIRE_NODE=1")
            self.skipTest("node not installed")

    def test_e2e_web01_prototype_keys_and_unbounded_mt_epss_rejected(self) -> None:
        res = _run_node_harness("""
globalThis.fetch = async () => new Response("{}", { status: 404 });
const env = {
  APP_VERSION: "0.3.1",
  DB: { prepare: () => ({ bind() { return this; }, first: async () => null, all: async () => ({ results: [] }), run: async () => ({}) }) },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };

const urls = [
  "https://deltat.dev/api/v1/assess?repo=a/b&cwe=CWE-89&cvss=CVSS:3.1/AV:constructor/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "https://deltat.dev/api/v1/assess?repo=a/b&cwe=CWE-89&cvss=CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:constructor",
  "https://deltat.dev/api/v1/assess?repo=a/b&cwe=CWE-89&cvss=8.8&mt=NaN",
  "https://deltat.dev/api/v1/assess?repo=a/b&cwe=CWE-89&cvss=8.8&mt=0",
  "https://deltat.dev/api/v1/assess?repo=a/b&cwe=CWE-89&cvss=8.8&mt=6",
  "https://deltat.dev/api/v1/assess?repo=a/b&cwe=CWE-89&cvss=8.8&mt=3.5",
  "https://deltat.dev/api/v1/assess?repo=a/b&cwe=CWE-89&cvss=8.8&epss=500",
  "https://deltat.dev/api/v1/assess?repo=a/b&cwe=CWE-89&cvss=8.8&epss=1e309",
  "https://deltat.dev/api/v1/assess?repo=a/b&cwe=CWE-89&cvss=8.8&epss=-0.1",
  "https://deltat.dev/api/v1/assess?repo=a/b&cwe=CWE-89&cvss=8.8&epss=NaN",
];
const statuses = [];
for (const u of urls) {
  const r = await worker.fetch(new Request(u), env, ctx);
  statuses.push(r.status);
}
const vrtProto = await worker.fetch(new Request("https://deltat.dev/api/v1/assess?repo=a/b&cwe=CWE-89&cvss=8.8&vrt=constructor"), env, ctx);
const vrtBody = await vrtProto.json();
console.log(JSON.stringify({ statuses, vrtStatus: vrtProto.status, vrtCwe: vrtBody.cwe?.id }));
""")
        self.assertEqual(res["statuses"], [400] * 10)
        self.assertEqual(res["vrtStatus"], 200)
        self.assertEqual(res["vrtCwe"], "CWE-89")

    def test_e2e_web02_origin_sanitized_in_js_and_robots(self) -> None:
        res = _run_node_harness("""
const evilOrigin = "https://evil.example/`+${alert(1)}+`";
const homeHtml = renderHomePage(evilOrigin);
const triageHtml = renderTriagePage(evilOrigin);
const docsHtml = renderDocsPage(evilOrigin);
const env = {
  APP_VERSION: "0.3.1",
  DB: { prepare: () => ({ bind() { return this; }, first: async () => null, all: async () => ({ results: [] }), run: async () => ({}) }) },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };
const robots = await worker.fetch(new Request("https://deltat.dev/robots.txt"), env, ctx);
const robotsText = await robots.text();
console.log(JSON.stringify({
  homeHasAlert: homeHtml.includes("alert(1)"),
  triageHasAlert: triageHtml.includes("alert(1)"),
  docsHasAlert: docsHtml.includes("alert(1)"),
  homeHasCanonical: homeHtml.includes("https://deltat.dev"),
  robotsText,
}));
""")
        self.assertFalse(res["homeHasAlert"])
        self.assertFalse(res["triageHasAlert"])
        self.assertFalse(res["docsHasAlert"])
        self.assertTrue(res["homeHasCanonical"])
        self.assertIn("Sitemap: https://deltat.dev/sitemap.xml", res["robotsText"])

    def test_e2e_web03_web04_web05_web06_head_nonce_redirect_and_vault_log_redaction(self) -> None:
        res = _run_node_harness("""
globalThis.fetch = async () => new Response("{}", { status: 404 });
const stored = new Map();
const logs = [];
const origLog = console.log;
console.log = (...args) => logs.push(args.join(" "));
const env = {
  APP_VERSION: "0.3.1",
  VAULT_ACCESS_KEY: "test-secret-vault-key",
  DB: {
    prepare(sql) {
      return {
        bind() { return this; },
        async first() {
          if (sql.includes("historical_ledger")) {
            return {
              entry_id: "CVE-2025-29927",
              year: 2025,
              cwe: "CWE-863",
              cvss_version: "3.1",
              cvss_base: 9.1,
              cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
              epss: 0.94,
              in_kev: 1,
              ransomware: 0,
              carver_prod: 25,
              vector_prod: "CARVER-V:1.0/C:4/A:5/R:5/V:5/E:4/Rz:4/MT:4",
              ssvc_prod: "ACT",
              ooda_prod: "BEHIND",
              dt_prod_human: "-3.5h",
              carver_hva: 28,
              ssvc_hva: "ACT",
              ooda_hva: "BEHIND",
              dt_hva_human: "-10d",
              title: "Next.js Middleware Auth Bypass",
              summary: "Test summary",
            };
          }
          return null;
        },
        async all() { return { results: [] }; },
        async run() { return {}; },
      };
    },
  },
  VAULT_BUCKET: {
    async put(key, body) {
      stored.set(key, "ok");
      return { key, size: 2, etag: "e1" };
    },
    async delete(key) { stored.delete(key); },
  },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };

// E2E-WEB-03: HEAD support on public routes
const headPaths = ["/", "/triage", "/ledger", "/docs", "/cve/CVE-2025-29927", "/favicon.svg", "/robots.txt", "/sitemap.xml", "/badge/vercel/next.js/CVE-2025-29927.svg"];
const headResults = [];
for (const p of headPaths) {
  const r = await worker.fetch(new Request("https://deltat.dev" + p, { method: "HEAD" }), env, ctx);
  const txt = await r.text();
  headResults.push({ p, status: r.status, empty: txt === "" });
}

// E2E-WEB-04: Per-request CSP nonce, no 'unsafe-inline' in script-src
const g1 = await worker.fetch(new Request("https://deltat.dev/"), env, ctx);
const g2 = await worker.fetch(new Request("https://deltat.dev/"), env, ctx);
const csp1 = g1.headers.get("Content-Security-Policy") || "";
const csp2 = g2.headers.get("Content-Security-Policy") || "";
const body1 = await g1.text();
const m1 = csp1.match(/script-src[^;]*'nonce-([^']+)'/);
const m2 = csp2.match(/script-src[^;]*'nonce-([^']+)'/);

// E2E-WEB-05: Collapse leading double slashes on www redirect
const redir = await worker.fetch(new Request("https://www.deltat.dev//evil.com?x=1"), env, ctx);

// E2E-WEB-06: Vault PUT/DELETE logs redact raw objKey
await worker.fetch(new Request("https://deltat.dev/api/v1/vault/secret/org-alpha/report.json", {
  method: "PUT",
  headers: { Authorization: "Bearer test-secret-vault-key", "Content-Type": "application/json" },
  body: "{}",
}), env, ctx);
await worker.fetch(new Request("https://deltat.dev/api/v1/vault/secret/org-alpha/report.json", {
  method: "DELETE",
  headers: { Authorization: "Bearer test-secret-vault-key" },
}), env, ctx);
console.log = origLog;

console.log(JSON.stringify({
  headResults,
  scriptSrcHasUnsafeInline: /script-src[^;]*'unsafe-inline'/.test(csp1),
  nonce1: m1 ? m1[1] : null,
  nonce2: m2 ? m2[1] : null,
  bodyHasMatchingNonce: m1 ? body1.includes(`<script nonce="${m1[1]}">`) : false,
  redirStatus: redir.status,
  redirLoc: redir.headers.get("Location"),
  vaultLogsContainRawKey: logs.some(l => l.includes("org-alpha/report.json")),
  vaultLogsContainKeyRef: logs.some(l => l.includes("key_ref")),
}));
""")
        for item in res["headResults"]:
            self.assertEqual(item["status"], 200, f"HEAD failed on {item['p']}")
            self.assertTrue(item["empty"], f"HEAD body not empty on {item['p']}")
        self.assertFalse(res["scriptSrcHasUnsafeInline"])
        self.assertIsNotNone(res["nonce1"])
        self.assertIsNotNone(res["nonce2"])
        self.assertNotEqual(res["nonce1"], res["nonce2"])
        self.assertTrue(res["bodyHasMatchingNonce"])
        self.assertEqual(res["redirStatus"], 301)
        self.assertEqual(res["redirLoc"], "https://deltat.dev/evil.com?x=1")
        self.assertFalse(res["vaultLogsContainRawKey"])
        self.assertTrue(res["vaultLogsContainKeyRef"])


class TestCiAndActionV031Security(unittest.TestCase):
    def test_e2e_ci01_ci03_ci04_ci06_ci07_workflow_invariants(self) -> None:
        ci_txt = CI_YML_PATH.read_text(encoding="utf-8")
        rel_txt = RELEASE_YML_PATH.read_text(encoding="utf-8")

        # E2E-CI-06: ci.yml declares explicit read-only permissions
        self.assertRegex(ci_txt, r"(?m)^permissions:\n\s+contents:\s*read\b")

        # E2E-CI-01: release.yml declares empty top-level permissions & pins all third-party actions to 40-hex SHAs
        self.assertRegex(rel_txt, r"(?m)^permissions:\s*\{\}\s*$")
        for wf_name, txt in (("ci.yml", ci_txt), ("release.yml", rel_txt)):
            for m in re.finditer(r"uses:\s*([^\s#]+)", txt):
                ref = m.group(1)
                if ref.startswith("./"):
                    continue
                self.assertRegex(
                    ref,
                    r"^[^@]+@[0-9a-f]{40}$",
                    f"{wf_name} uses unpinned action reference: {ref}",
                )

        # E2E-CI-03: sync-homebrew uses mktemp + EXIT trap and never embeds TAP_TOKEN in clone URL
        self.assertIn("trap 'rm -rf \"${WORK_DIR}\"' EXIT", rel_txt)
        self.assertNotIn("x-access-token:${TAP_TOKEN}@", rel_txt)

        # E2E-CI-04 & E2E-CI-07: pinned build version, version regex, TAG & TARBALL_SHA validation
        self.assertRegex(rel_txt, r'"build==[0-9][^"]*"')
        self.assertIn("git ls-remote --tags", rel_txt)
        self.assertIn("^[0-9a-f]{64}$", rel_txt)
        self.assertIn(r"[0-9]+\.[0-9]+\.[0-9]+", rel_txt)

    def test_e2e_ci05_action_blocks_grandparent_symlink_and_runner_temp_root(self) -> None:
        action_py = _extract_action_python()
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            ws = tdp / "ws"
            rtemp = tdp / "rtemp"
            outside = tdp / "outside"
            ws.mkdir()
            rtemp.mkdir()
            outside.mkdir()
            (ws / "app.py").write_text("print('ok')\n", encoding="utf-8")

            other_state = rtemp / "other_action_state.json"
            other_state.write_text('{"keep":true}', encoding="utf-8")

            env_base = {
                **os.environ,
                "PYTHONPATH": str(REPO_ROOT / "src"),
                "RUNNER_TEMP": str(rtemp),
                "GITHUB_WORKSPACE": str(ws),
                "INPUT_TARGET_REPO": str(ws),
                "INPUT_CWE": "CWE-89",
                "INPUT_CVSS": "8.8",
                "INPUT_OFFLINE": "true",
            }

            # 1. Arbitrary file in $RUNNER_TEMP root must be rejected
            cp_rtemp = subprocess.run(
                [sys.executable, "-c", action_py],
                env={**env_base, "INPUT_SARIF_FILE": str(other_state)},
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(cp_rtemp.returncode, 1)
            self.assertEqual(other_state.read_text(encoding="utf-8"), '{"keep":true}')

            # 2. Dedicated $RUNNER_TEMP/delta-t subdir IS permitted
            dedicated_sarif = rtemp / "delta-t" / "out.sarif"
            cp_ok = subprocess.run(
                [sys.executable, "-c", action_py],
                env={**env_base, "INPUT_SARIF_FILE": str(dedicated_sarif)},
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(cp_ok.returncode, 0, (cp_ok.stderr or "") + (cp_ok.stdout or ""))
            self.assertTrue(dedicated_sarif.is_file())

            # 3. Grandparent symlink directory must be rejected even without GITHUB_WORKSPACE
            if _can_create_symlinks(tdp):
                gp_sym = tdp / "gp_sym"
                os.symlink(outside, gp_sym)
                env_no_ws = {k: v for k, v in env_base.items() if k != "GITHUB_WORKSPACE"}
                cp_gp = subprocess.run(
                    [sys.executable, "-c", action_py],
                    env={**env_no_ws, "INPUT_SARIF_FILE": str(gp_sym / "sub" / "evil.sarif")},
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                self.assertEqual(cp_gp.returncode, 1)
                self.assertFalse((outside / "sub" / "evil.sarif").exists())

    def test_e2e_ci08_sync_github_wiki_strict_remote_validation(self) -> None:
        spec = importlib.util.spec_from_file_location("sync_github_wiki_v031", SYNC_WIKI_PATH)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        for bad in (
            "https://github.com/../evil.wiki.git",
            "https://github.com/ThatRetiredDude/delta-t.git",
            "https://github.com/ThatRetiredDude/delta-t",
            "git@github.com:ThatRetiredDude/delta-t.git",
            "https://github.com/ThatRetiredDude/..wiki.git",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    mod._validate_wiki_remote(bad)

        self.assertEqual(
            mod._validate_wiki_remote("https://github.com/ThatRetiredDude/delta-t.wiki.git"),
            "https://github.com/ThatRetiredDude/delta-t.wiki.git",
        )
        self.assertEqual(
            mod._validate_wiki_remote("git@github.com:ThatRetiredDude/delta-t.wiki.git"),
            "git@github.com:ThatRetiredDude/delta-t.wiki.git",
        )


if __name__ == "__main__":
    unittest.main()
