# SPDX-License-Identifier: Apache-2.0
"""Security regression tests for the Cloudflare Edge Companion (EDGE-01 through EDGE-10)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKER_PATH = REPO_ROOT / "cloudflare-companion" / "src" / "worker.mjs"
WRANGLER_PATH = REPO_ROOT / "cloudflare-companion" / "wrangler.jsonc"
SCHEMA_PATH = REPO_ROOT / "cloudflare-companion" / "schema.sql"


def _run_node_harness(js_body: str) -> dict:
    """Execute a self-contained ESM Node script importing worker.mjs with mocked Cloudflare bindings."""
    script = f"""
import crypto from "node:crypto";
globalThis.crypto.subtle.timingSafeEqual = (a, b) => crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
import worker from {json.dumps(WORKER_PATH.as_uri())};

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


class TestEdgeCompanionSecurity(unittest.TestCase):
    def setUp(self) -> None:
        if not shutil.which("node"):
            if os.environ.get("DELTA_T_REQUIRE_NODE") == "1":
                self.fail("node is required when DELTA_T_REQUIRE_NODE=1")
            self.skipTest("node not installed")

    def test_edge01_github_ssrf_traversal_blocked(self) -> None:
        res = _run_node_harness("""
const fetchCalls = [];
globalThis.fetch = async (url, init) => {
  fetchCalls.push({ url: String(url), auth: Boolean(init?.headers?.Authorization) });
  return new Response("{}", { status: 404 });
};
const env = {
  APP_VERSION: "0.3.0",
  GITHUB_TOKEN: "ghp_secret",
  DB: { prepare: () => ({ bind() { return this; }, first: async () => null, all: async () => ({ results: [] }), run: async () => ({}) }) },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };

for (const bad of ["../user", "..%2Fuser", "owner/..", "./repo", "owner/a..b", "-bad/repo"]) {
  await worker.fetch(new Request(`https://edge.example/api/v1/assess?repo=${encodeURIComponent(bad)}&cvss=8.8`), env, ctx);
}
const badgeTrav = await worker.fetch(new Request("https://edge.example/badge/..%2Fuser/repo/CVE-2024-1234.svg"), env, ctx);
const badgeDotDot = await worker.fetch(new Request("https://edge.example/badge/owner/../CVE-2024-1234.svg"), env, ctx);
const validResp = await worker.fetch(new Request("https://edge.example/api/v1/assess?repo=vercel/next.js&cvss=8.8"), env, ctx);
console.log(JSON.stringify({
  fetchCalls,
  badgeTravStatus: badgeTrav.status,
  badgeDotDotStatus: badgeDotDot.status,
  validStatus: validResp.status,
}));
""")
        # Only the legitimate vercel/next.js request should hit api.github.com
        self.assertEqual(len(res["fetchCalls"]), 1)
        self.assertEqual(res["fetchCalls"][0]["url"], "https://api.github.com/repos/vercel/next.js")
        self.assertEqual(res["badgeTravStatus"], 400)
        self.assertEqual(res["badgeDotDotStatus"], 404)  # URL normalized away before /badge/:o/:r/:c
        self.assertEqual(res["validStatus"], 200)

    def test_edge02_dom_xss_escaping_and_assess_input_validation(self) -> None:
        res = _run_node_harness("""
globalThis.fetch = async () => new Response("{}", { status: 404 });
const env = {
  APP_VERSION: "0.3.0",
  DB: { prepare: () => ({ bind() { return this; }, first: async () => null, all: async () => ({ results: [] }), run: async () => ({}) }) },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };

const badCvss = await worker.fetch(new Request("https://edge.example/api/v1/assess?repo=a/b&cvss=8.8%3Cimg%20src=x%20onerror=alert(1)%3E"), env, ctx);
const badCwe = await worker.fetch(new Request("https://edge.example/api/v1/assess?repo=a/b&cwe=CWE-89%3Csvg/onload=alert(1)%3E&cvss=8.8"), env, ctx);
const badCve = await worker.fetch(new Request("https://edge.example/api/v1/assess?repo=a/b&cve=CVE-2024-1234%22%3E%3Cscript%3E"), env, ctx);
const badRepo = await worker.fetch(new Request("https://edge.example/api/v1/assess?repo=a%22%3E%3Cimg%20src=x%3E&cvss=8.8"), env, ctx);
const badRepoJson = await badRepo.json();
const homeResp = await worker.fetch(new Request("https://edge.example/"), env, ctx);
const triageResp = await worker.fetch(new Request("https://edge.example/triage"), env, ctx);
const ledgerResp = await worker.fetch(new Request("https://edge.example/ledger"), env, ctx);
const docsResp = await worker.fetch(new Request("https://edge.example/docs"), env, ctx);
const homeHtml = await homeResp.text();
const triageHtml = await triageResp.text();
const ledgerHtml = await ledgerResp.text();
const docsHtml = await docsResp.text();
console.log(JSON.stringify({
  badCvssStatus: badCvss.status,
  badCweStatus: badCwe.status,
  badCveStatus: badCve.status,
  badRepoTarget: badRepoJson.target_repo,
  allPages200: homeResp.status === 200 && triageResp.status === 200 && ledgerResp.status === 200 && docsResp.status === 200,
  hasInlineKevOnclick: triageHtml.includes("onclick=\\"setPreset('vercel/next.js','${x.cve_id}'"),
  hasDelegatedKevBtn: triageHtml.includes("kev-score-btn") && triageHtml.includes("data-cve=\\"${escHtml(x.cve_id)}\\""),
  escapesMtOverlay: triageHtml.includes("${escHtml(d.mt_overlay)}"),
  escapesCweAction: triageHtml.includes("${escHtml(d.cwe.id)} — ${escHtml(d.mitigation_tempo.action)}"),
  escapesBenchSplit: ledgerHtml.includes("${escHtml(r.split_name)}"),
  escapesKevVendor: triageHtml.includes("${escHtml(x.vendor)} · ${escHtml(x.product)}"),
  hasH1OnAllPages: homeHtml.includes("<h1") && triageHtml.includes("<h1") && ledgerHtml.includes("<h1") && docsHtml.includes("<h1"),
}));
""")
        self.assertEqual(res["badCvssStatus"], 400)
        self.assertEqual(res["badCweStatus"], 400)
        self.assertEqual(res["badCveStatus"], 400)
        self.assertNotIn("<", res["badRepoTarget"])
        self.assertNotIn('"', res["badRepoTarget"])
        self.assertTrue(res["allPages200"])
        self.assertFalse(res["hasInlineKevOnclick"])
        self.assertTrue(res["hasDelegatedKevBtn"])
        self.assertTrue(res["escapesMtOverlay"])
        self.assertTrue(res["escapesCweAction"])
        self.assertTrue(res["escapesBenchSplit"])
        self.assertTrue(res["escapesKevVendor"])
        self.assertTrue(res["hasH1OnAllPages"])

    def test_edge03_r2_vault_security_headers_traversal_size_and_cors(self) -> None:
        res = _run_node_harness("""
const r2Store = new Map();
const env = {
  APP_VERSION: "0.3.0",
  VAULT_ACCESS_KEY: "test-vault-secret",
  DB: { prepare: () => ({ bind() { return this; }, first: async () => null, all: async () => ({ results: [] }), run: async () => ({}) }) },
  VAULT_BUCKET: {
    async list() { return { truncated: false, objects: [] }; },
    async get(key) {
      const v = r2Store.get(key);
      if (!v) return null;
      return {
        body: v.body,
        httpEtag: '"etag-1"',
        writeHttpMetadata(h) { if (v.ct) h.set("Content-Type", v.ct); },
      };
    },
    async put(key, body, opts) {
      const text = body ? await new Response(body).text() : "";
      r2Store.set(key, { body: text, ct: opts?.httpMetadata?.contentType });
      return { key, size: text.length, etag: "etag-1" };
    },
    async delete(key) { r2Store.delete(key); },
  },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };
const auth = { Authorization: "Bearer test-vault-secret" };

// Traversal keys rejected
const trav1 = await worker.fetch(new Request("https://edge.example/api/v1/vault/foo%2F..%2Fevil.html", { method: "PUT", headers: auth, body: "x" }), env, ctx);
const trav2 = await worker.fetch(new Request("https://edge.example/api/v1/vault/foo%5Cbar", { method: "PUT", headers: auth, body: "x" }), env, ctx);
const trav3 = await worker.fetch(new Request("https://edge.example/api/v1/vault/.%2Fsecret", { method: "PUT", headers: auth, body: "x" }), env, ctx);
const overLong = await worker.fetch(new Request(`https://edge.example/api/v1/vault/${"a".repeat(520)}`, { method: "PUT", headers: auth, body: "x" }), env, ctx);

// Stored XSS HTML forced to safe octet-stream + attachment + sandbox CSP + nosniff + no wildcard CORS
const putHtml = await worker.fetch(new Request("https://edge.example/api/v1/vault/reports/evil.html", {
  method: "PUT",
  headers: { ...auth, "Content-Type": "text/html; charset=utf-8" },
  body: "<script>alert(1)</script>",
}), env, ctx);
const getHtml = await worker.fetch(new Request("https://edge.example/api/v1/vault/reports/evil.html", { headers: auth }), env, ctx);

// Oversized Content-Length rejected with 413
const bigPut = await worker.fetch(new Request("https://edge.example/api/v1/vault/reports/big.bin", {
  method: "PUT",
  headers: { ...auth, "Content-Length": String(30 * 1024 * 1024) },
  body: "tiny",
}), env, ctx);

// Unsupported method returns 405
const postVault = await worker.fetch(new Request("https://edge.example/api/v1/vault/reports/evil.html", { method: "POST", headers: auth }), env, ctx);

// Admin route omits wildcard CORS
const adminUnauth = await worker.fetch(new Request("https://edge.example/api/v1/admin/sync", { method: "POST" }), env, ctx);

console.log(JSON.stringify({
  trav1: trav1.status,
  trav2: trav2.status,
  trav3: trav3.status,
  overLong: overLong.status,
  putHtml: putHtml.status,
  getHtmlStatus: getHtml.status,
  getHtmlCt: getHtml.headers.get("Content-Type"),
  getHtmlCd: getHtml.headers.get("Content-Disposition"),
  getHtmlXcto: getHtml.headers.get("X-Content-Type-Options"),
  getHtmlCsp: getHtml.headers.get("Content-Security-Policy"),
  getHtmlCc: getHtml.headers.get("Cache-Control"),
  getHtmlAcao: getHtml.headers.get("Access-Control-Allow-Origin"),
  bigPut: bigPut.status,
  postVault: postVault.status,
  adminAcao: adminUnauth.headers.get("Access-Control-Allow-Origin"),
  adminCc: adminUnauth.headers.get("Cache-Control"),
}));
""")
        self.assertEqual(res["trav1"], 400)
        self.assertEqual(res["trav2"], 400)
        self.assertEqual(res["trav3"], 400)
        self.assertEqual(res["overLong"], 400)
        self.assertEqual(res["putHtml"], 201)
        self.assertEqual(res["getHtmlStatus"], 200)
        self.assertEqual(res["getHtmlCt"], "application/octet-stream")
        self.assertIn("attachment", res["getHtmlCd"])
        self.assertIn('filename="evil.html"', res["getHtmlCd"])
        self.assertEqual(res["getHtmlXcto"], "nosniff")
        self.assertIn("sandbox", res["getHtmlCsp"])
        self.assertEqual(res["getHtmlCc"], "no-store")
        self.assertIsNone(res["getHtmlAcao"])
        self.assertEqual(res["bigPut"], 413)
        self.assertEqual(res["postVault"], 405)
        self.assertIsNone(res["adminAcao"])
        self.assertEqual(res["adminCc"], "no-store")

    def test_edge04_upstream_validation_and_telemetry_bounds(self) -> None:
        res = _run_node_harness("""
const fetchCalls = [];
globalThis.fetch = async (url) => { fetchCalls.push(String(url)); return new Response("{}", { status: 404 }); };
const env = {
  APP_VERSION: "0.3.0",
  GITHUB_TOKEN: "ghp_secret",
  DB: { prepare: () => ({ bind() { return this; }, first: async () => null, all: async () => ({ results: [] }), run: async () => ({}) }) },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };

const badIntel = await worker.fetch(new Request("https://edge.example/api/v1/intel/CVE-FAKE-999999"), env, ctx);
const badTelSize = await worker.fetch(new Request("https://edge.example/api/v1/telemetry", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ cwe_id: "CWE-89", pad: "x".repeat(5000) }),
}), env, ctx);
const badTelEnum = await worker.fetch(new Request("https://edge.example/api/v1/telemetry", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ cwe_id: "CWE-89", ssvc_decision: "HACKED" }),
}), env, ctx);
const badTelMt = await worker.fetch(new Request("https://edge.example/api/v1/telemetry", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ cwe_id: "CWE-89", mt_score: 99 }),
}), env, ctx);
const okTel = await worker.fetch(new Request("https://edge.example/api/v1/telemetry", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ cwe_id: "CWE-89", cvss_version: "3.1", mt_score: 4, ooda_status: "BEHIND", ssvc_decision: "ACT", cvss_base: 9.8, carver_raw: 28 }),
}), env, ctx);

console.log(JSON.stringify({
  fetchCalls,
  badIntel: badIntel.status,
  badTelSize: badTelSize.status,
  badTelEnum: badTelEnum.status,
  badTelMt: badTelMt.status,
  okTel: okTel.status,
}));
""")
        self.assertEqual(res["badIntel"], 400)
        self.assertEqual(res["fetchCalls"], [])
        self.assertEqual(res["badTelSize"], 413)
        self.assertEqual(res["badTelEnum"], 400)
        self.assertEqual(res["badTelMt"], 400)
        self.assertEqual(res["okTel"], 202)

    def test_edge05_intel_batch_chunks_under_d1_100_bind_limit(self) -> None:
        res = _run_node_harness("""
const bindCounts = [];
const env = {
  APP_VERSION: "0.3.0",
  DB: {
    prepare(sql) {
      return {
        bind(...args) { bindCounts.push(args.length); return this; },
        async all() { return { results: [] }; },
      };
    },
  },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };
// 190 valid unique CVEs + duplicates + invalid IDs
const cves = [];
for (let i = 0; i < 190; i++) cves.push(`CVE-2024-${1000 + i}`);
cves.push("CVE-2024-1000", "CVE-FAKE-999", "not-a-cve");
const r = await worker.fetch(new Request("https://edge.example/api/v1/intel/batch", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ cves }),
}), env, ctx);
const body = await r.json();
console.log(JSON.stringify({ status: r.status, count: body.count, maxBinds: Math.max(...bindCounts), queryCount: bindCounts.length }));
""")
        self.assertEqual(res["status"], 200)
        self.assertEqual(res["count"], 190)
        self.assertLessEqual(res["maxBinds"], 80)
        # 190 -> 3 chunks (80, 80, 30) x 3 tables = 9 queries
        self.assertEqual(res["queryCount"], 9)

    def test_edge06_security_headers_on_ui_and_svg_badges(self) -> None:
        res = _run_node_harness("""
globalThis.fetch = async () => new Response("{}", { status: 404 });
const env = {
  APP_VERSION: "0.3.0",
  DB: { prepare: () => ({ bind() { return this; }, first: async () => null, all: async () => ({ results: [] }), run: async () => ({}) }) },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };
const ui = await worker.fetch(new Request("https://edge.example/"), env, ctx);
const triage = await worker.fetch(new Request("https://edge.example/triage"), env, ctx);
const ledger = await worker.fetch(new Request("https://edge.example/ledger"), env, ctx);
const docs = await worker.fetch(new Request("https://edge.example/docs"), env, ctx);
const fav = await worker.fetch(new Request("https://edge.example/favicon.svg"), env, ctx);
const robots = await worker.fetch(new Request("https://edge.example/robots.txt"), env, ctx);
const sitemap = await worker.fetch(new Request("https://edge.example/sitemap.xml"), env, ctx);
const apiRedir = await worker.fetch(new Request("https://edge.example/api"), env, ctx);
const badge = await worker.fetch(new Request("https://edge.example/badge/vercel/next.js/CVE-2025-29927.svg"), env, ctx);
console.log(JSON.stringify({
  uiHeaders: Object.fromEntries(ui.headers.entries()),
  triageHeaders: Object.fromEntries(triage.headers.entries()),
  ledgerHeaders: Object.fromEntries(ledger.headers.entries()),
  docsHeaders: Object.fromEntries(docs.headers.entries()),
  favStatus: fav.status,
  favCsp: fav.headers.get("Content-Security-Policy"),
  robotsStatus: robots.status,
  sitemapStatus: sitemap.status,
  apiRedirStatus: apiRedir.status,
  apiRedirLoc: apiRedir.headers.get("Location"),
  badgeHeaders: Object.fromEntries(badge.headers.entries()),
}));
""")
        for hdr_key in ("uiHeaders", "triageHeaders", "ledgerHeaders", "docsHeaders"):
            ui_h = res[hdr_key]
            self.assertEqual(ui_h.get("x-content-type-options"), "nosniff")
            self.assertEqual(ui_h.get("x-frame-options"), "DENY")
            self.assertEqual(ui_h.get("referrer-policy"), "no-referrer")
            self.assertIn("frame-ancestors 'none'", ui_h.get("content-security-policy", ""))
            self.assertIn("geolocation=()", ui_h.get("permissions-policy", ""))
        self.assertEqual(res["favStatus"], 200)
        self.assertIn("sandbox", res["favCsp"] or "")
        self.assertEqual(res["robotsStatus"], 200)
        self.assertEqual(res["sitemapStatus"], 200)
        self.assertEqual(res["apiRedirStatus"], 302)
        self.assertEqual(res["apiRedirLoc"], "/docs#api")
        b_h = res["badgeHeaders"]
        self.assertEqual(b_h.get("x-content-type-options"), "nosniff")
        self.assertIn("sandbox", b_h.get("content-security-policy", ""))

    def test_edge07_cwe_profiles_lookup_and_rebuild_cap(self) -> None:
        res = _run_node_harness("""
globalThis.fetch = async () => new Response("{}", { status: 404 });
const env = {
  APP_VERSION: "0.3.0",
  DB: { prepare: () => ({ bind() { return this; }, first: async () => null, all: async () => ({ results: [] }), run: async () => ({}) }) },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };
const r89 = await worker.fetch(new Request("https://edge.example/api/v1/assess?repo=a/b&cwe=CWE-89&cvss=9.8"), env, ctx);
const r506 = await worker.fetch(new Request("https://edge.example/api/v1/assess?repo=a/b&cwe=CWE-506&cvss=10.0"), env, ctx);
console.log(JSON.stringify({ c89: await r89.json(), c506: await r506.json() }));
""")
        self.assertEqual(res["c89"]["cwe"]["name"], "SQL Injection")
        self.assertEqual(res["c89"]["cwe"]["family"], "data-exfil")
        self.assertEqual(res["c506"]["cwe"]["name"], "Embedded Malicious Code")
        self.assertEqual(res["c506"]["cwe"]["family"], "supply-chain")
        # CWE-506 has rebuild: true -> MT must be capped <= 3 without explicit --waf
        self.assertLessEqual(res["c506"]["mitigation_tempo"]["score"], 3)

    def test_edge08_malformed_inputs_400_and_no_500_detail_leak(self) -> None:
        res = _run_node_harness("""
const env = {
  APP_VERSION: "0.3.0",
  DB: {
    prepare() {
      return {
        bind() { return this; },
        async first() { throw new Error("D1_INTERNAL_SECRET_SCHEMA_DETAIL"); },
        async all() { throw new Error("D1_INTERNAL_SECRET_SCHEMA_DETAIL"); },
        async run() { return {}; },
      };
    },
  },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };
const badEnc1 = await worker.fetch(new Request("https://edge.example/api/v1/intel/%E0%A4%A"), env, ctx);
const badEnc2 = await worker.fetch(new Request("https://edge.example/api/v1/ledger/%E0%A4%A"), env, ctx);
const badJson = await worker.fetch(new Request("https://edge.example/api/v1/assess", { method: "POST", body: "{broken" }), env, ctx);
const nullJson = await worker.fetch(new Request("https://edge.example/api/v1/assess", { method: "POST", body: "null" }), env, ctx);
const dbErr = await worker.fetch(new Request("https://edge.example/api/v1/kev/recent"), env, ctx);
console.log(JSON.stringify({
  badEnc1: badEnc1.status,
  badEnc2: badEnc2.status,
  badJson: badJson.status,
  nullJson: nullJson.status,
  dbErrStatus: dbErr.status,
  dbErrBody: await dbErr.json(),
}));
""")
        self.assertEqual(res["badEnc1"], 400)
        self.assertEqual(res["badEnc2"], 400)
        self.assertEqual(res["badJson"], 400)
        self.assertEqual(res["nullJson"], 400)
        self.assertEqual(res["dbErrStatus"], 500)
        self.assertNotIn("detail", res["dbErrBody"])
        self.assertNotIn("D1_INTERNAL", json.dumps(res["dbErrBody"]))

    def test_edge09_ledger_offset_cap_like_escape_and_schema_indexes(self) -> None:
        res = _run_node_harness("""
const queries = [];
const env = {
  APP_VERSION: "0.3.0",
  DB: {
    prepare(sql) {
      return {
        bind(...args) { queries.push({ sql, args }); return this; },
        async first() { return { total: 0 }; },
        async all() { return { results: [], meta: { duration: 1 } }; },
      };
    },
  },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };
const r = await worker.fetch(new Request("https://edge.example/api/v1/ledger/search?q=VRT:broken_access&offset=9999999"), env, ctx);
console.log(JSON.stringify({ status: r.status, body: await r.json(), queries }));
""")
        self.assertEqual(res["status"], 200)
        self.assertEqual(res["body"]["offset"], 10000)
        like_queries = [q for q in res["queries"] if "LIKE" in q["sql"]]
        self.assertTrue(like_queries)
        self.assertIn("ESCAPE '\\'", like_queries[0]["sql"])
        self.assertEqual(like_queries[0]["args"][0], "VRT:broken\\_access%")

        schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
        self.assertIn("idx_ledger_in_kev", schema_sql)
        self.assertIn("idx_ledger_ransomware", schema_sql)

    def test_edge10_wrangler_preview_urls_and_cron_empty_guard(self) -> None:
        wrangler_text = WRANGLER_PATH.read_text(encoding="utf-8")
        self.assertIn('"preview_urls": false', wrangler_text)

        res = _run_node_harness("""
let putCalled = false;
globalThis.fetch = async () => new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 });
const env = {
  APP_VERSION: "0.3.0",
  VAULT_ACCESS_KEY: "k",
  VAULT_BUCKET: { async put() { putCalled = true; } },
  DB: { prepare: () => ({ bind() { return this; } }), async batch() {} },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };
const r = await worker.fetch(new Request("https://edge.example/api/v1/admin/sync", {
  method: "POST",
  headers: { Authorization: "Bearer k" },
}), env, ctx);
console.log(JSON.stringify({ status: r.status, putCalled }));
""")
        # Empty KEV feed must fail before overwriting R2 vault
        self.assertEqual(res["status"], 500)
        self.assertFalse(res["putCalled"])

    def test_rv03_and_rv04_double_encoded_vault_key_and_cwe506_waf_cap(self) -> None:
        res = _run_node_harness("""
globalThis.fetch = async (url) => {
  if (String(url).includes("/repos/psf/requests")) {
    return new Response(JSON.stringify({ full_name: "psf/requests", private: false, stargazers_count: 50000, forks_count: 9000 }), { status: 200 });
  }
  return new Response("{}", { status: 404 });
};
const env = {
  APP_VERSION: "0.3.0",
  VAULT_ACCESS_KEY: "k",
  VAULT_BUCKET: { async put() { throw new Error("should not put"); } },
  DB: { prepare: () => ({ bind() { return this; }, first: async () => null, all: async () => ({ results: [] }), run: async () => ({}) }) },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };
const dblEnc = await worker.fetch(new Request("https://edge.example/api/v1/vault/%252e%252e/secret", {
  method: "PUT",
  headers: { Authorization: "Bearer k" },
  body: "x",
}), env, ctx);
const cwe506 = await worker.fetch(new Request("https://edge.example/api/v1/assess?repo=psf/requests&cwe=CWE-506&cvss=CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H&waf=true"), env, ctx);
console.log(JSON.stringify({ dblStatus: dblEnc.status, cwe506: await cwe506.json() }));
""")
        self.assertEqual(res["dblStatus"], 400)
        self.assertLessEqual(res["cwe506"]["mitigation_tempo"]["score"], 3)

    def test_custom_domain_www_redirect_and_hsts(self) -> None:
        res = _run_node_harness("""
const env = {
  APP_VERSION: "0.3.0",
  DB: { prepare: () => ({ bind() { return this; }, first: async () => null, all: async () => ({ results: [] }), run: async () => ({}) }) },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };
const www = await worker.fetch(new Request("https://www.deltat.dev/api/v1/health?x=1"), env, ctx);
const apex = await worker.fetch(new Request("https://deltat.dev/"), env, ctx);
console.log(JSON.stringify({
  wwwStatus: www.status,
  wwwLoc: www.headers.get("Location"),
  wwwHsts: www.headers.get("Strict-Transport-Security"),
  apexStatus: apex.status,
  apexHsts: apex.headers.get("Strict-Transport-Security"),
}));
""")
        self.assertEqual(res["wwwStatus"], 301)
        self.assertEqual(res["wwwLoc"], "https://deltat.dev/api/v1/health?x=1")
        self.assertIn("max-age=31536000", res["wwwHsts"] or "")
        self.assertEqual(res["apexStatus"], 200)
        self.assertIn("max-age=31536000", res["apexHsts"] or "")

    def test_permalink_cve_and_ledger_og_cards_security_headers_and_xss_escaping(self) -> None:
        res = _run_node_harness("""
const env = {
  APP_VERSION: "0.3.0",
  DB: {
    prepare(sql) {
      let boundId = "";
      return {
        bind(arg) { boundId = String(arg || ""); return this; },
        async first() {
          if (sql.includes("historical_ledger") && boundId === "CVE-2025-29927") {
            return {
              entry_id: "CVE-2025-29927",
              year: 2025,
              family: "cvss_31",
              cwe: "CWE-863",
              cvss_version: "3.1",
              cvss_base: 9.1,
              cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
              epss: 0.94,
              in_kev: 1,
              ransomware: 1,
              carver_prod: 29,
              vector_prod: "CARVER-V:1.0/C:4/A:5/R:5/V:5/E:5/Rz:5/MT:4",
              ssvc_prod: "ACT",
              ooda_prod: "BEHIND",
              dt_prod_human: "-3.5h",
              carver_hva: 30,
              ssvc_hva: "ACT",
              ooda_hva: "BEHIND",
              dt_hva_human: "-10d",
              title: 'Next.js Auth Bypass <script>alert("xss")</script>',
              summary: 'Hostile summary "><img src=x onerror=alert(1)>',
            };
          }
          if (sql.includes("historical_ledger") && boundId === "VRT:SERVER_SIDE_INJECTION.SQL_INJECTION") {
            return {
              entry_id: "VRT:SERVER_SIDE_INJECTION.SQL_INJECTION",
              year: 2026,
              family: "bugcrowd_vrt",
              cwe: "CWE-89",
              cvss_version: "3.1",
              cvss_base: 9.8,
              cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
              epss: 0.15,
              in_kev: 0,
              ransomware: 0,
              carver_prod: 27,
              vector_prod: "CARVER-V:1.0/C:4/A:5/R:5/V:5/E:4/Rz:4/MT:4",
              ssvc_prod: "TRACK*",
              ooda_prod: "CONTESTED",
              dt_prod_human: "-2h",
              carver_hva: 29,
              ssvc_hva: "ATTEND",
              ooda_hva: "BEHIND",
              dt_hva_human: "-9.9d",
              title: "SQL Injection",
              summary: "Classic SQLi",
            };
          }
          return null;
        },
      };
    },
  },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };
const okCve = await worker.fetch(new Request("https://deltat.dev/cve/CVE-2025-29927"), env, ctx);
const okCveHtml = await okCve.text();
const okVrt = await worker.fetch(new Request("https://deltat.dev/ledger/VRT:SERVER_SIDE_INJECTION.SQL_INJECTION"), env, ctx);
const badXss = await worker.fetch(new Request("https://deltat.dev/cve/bad%3Cscript%3E"), env, ctx);
const missing = await worker.fetch(new Request("https://deltat.dev/cve/CVE-2099-99999"), env, ctx);
console.log(JSON.stringify({
  okStatus: okCve.status,
  okHeaders: Object.fromEntries(okCve.headers.entries()),
  okHtml: okCveHtml,
  okVrtStatus: okVrt.status,
  badStatus: badXss.status,
  missingStatus: missing.status,
}));
""")
        self.assertEqual(res["okStatus"], 200)
        self.assertEqual(res["okVrtStatus"], 200)
        self.assertEqual(res["badStatus"], 400)
        self.assertEqual(res["missingStatus"], 404)
        html = res["okHtml"]
        self.assertIn('property="og:title"', html)
        self.assertIn('property="og:type" content="website"', html)
        self.assertIn('property="og:url" content="https://deltat.dev/cve/CVE-2025-29927"', html)
        self.assertIn('name="twitter:card"', html)
        self.assertIn("/triage?cve=CVE-2025-29927", html)
        self.assertIn("/api/v1/ledger/CVE-2025-29927", html)
        self.assertNotIn("<script>alert(", html)
        self.assertNotIn("<img src=x onerror=alert(1)>", html)
        self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", html)
        self.assertIn("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;", html)
        h = res["okHeaders"]
        self.assertIn("default-src 'self'", h.get("content-security-policy", ""))
        self.assertIn("max-age=31536000", h.get("strict-transport-security", ""))
        self.assertEqual(h.get("x-content-type-options"), "nosniff")
        self.assertEqual(h.get("x-frame-options"), "DENY")
        self.assertEqual(h.get("referrer-policy"), "no-referrer")
        self.assertIn("geolocation=()", h.get("permissions-policy", ""))

    def test_ssvc_role_deployer_vs_coordinator_parity(self) -> None:
        res = _run_node_harness("""
globalThis.fetch = async () => new Response("{}", { status: 404 });
const env = {
  APP_VERSION: "0.4.2",
  DB: { prepare: () => ({ bind() { return this; }, first: async () => null, all: async () => ({ results: [] }), run: async () => ({}) }) },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };
const baseUrl = "https://deltat.dev/api/v1/assess?repo=acme/internal-svc&cwe=CWE-89&cvss=CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H&poc=true&exposure=internet&mission=prod";
const rCoord = await worker.fetch(new Request(baseUrl + "&ssvc_role=coordinator"), env, ctx);
const rDeploy = await worker.fetch(new Request(baseUrl + "&ssvc_role=deployer"), env, ctx);
const rDeployHi = await worker.fetch(new Request(baseUrl + "&ssvc_role=deployer&safety_impact=critical"), env, ctx);
const rDeployMf = await worker.fetch(new Request(baseUrl + "&kev=true&ssvc_role=deployer&mission_impact=mission_failure"), env, ctx);
const rLegacy = await worker.fetch(new Request(baseUrl + "&ssvc_role=deployer-legacy"), env, ctx);
const rBad = await worker.fetch(new Request(baseUrl + "&ssvc_role=invalid"), env, ctx);
const rBadSafety = await worker.fetch(new Request(baseUrl + "&ssvc_role=deployer&safety_impact=bogus"), env, ctx);
const rBadExp = await worker.fetch(new Request(baseUrl + "&ssvc_role=deployer&ssvc_exposure=bogus"), env, ctx);
const rBadMission = await worker.fetch(new Request(baseUrl + "&ssvc_role=deployer&mission_impact=bogus"), env, ctx);
console.log(JSON.stringify({
  coord: await rCoord.json(),
  deploy: await rDeploy.json(),
  deployHi: await rDeployHi.json(),
  deployMf: await rDeployMf.json(),
  legacyStatus: rLegacy.status,
  badStatus: rBad.status,
  badSafetyStatus: rBadSafety.status,
  badExpStatus: rBadExp.status,
  badMissionStatus: rBadMission.status,
}));
""")
        self.assertEqual(res["coord"]["schema_version"], "carver-v/1.1-draft")
        self.assertEqual(res["coord"]["ssvc_role"], "coordinator")
        self.assertEqual(res["coord"]["carver_v"]["ssvc_decision"], "TRACK*")
        self.assertEqual(res["coord"]["carver_v"]["gov_cisa_ssvc_decision"], "TRACK*")
        self.assertEqual(res["coord"]["carver_v"]["ssvc_decision_tree"]["tree_id"], "cisa_coordinator_2_0_3")
        self.assertIn("input_provenance", res["coord"]["carver_v"]["ssvc_decision_tree"])

        self.assertEqual(res["deploy"]["schema_version"], "carver-v/1.1-draft")
        self.assertEqual(res["deploy"]["ssvc_role"], "deployer")
        self.assertEqual(res["deploy"]["carver_v"]["ssvc_decision"], "SCHEDULED")
        self.assertIsNone(res["deploy"]["carver_v"]["gov_cisa_ssvc_decision"])
        self.assertEqual(res["deploy"]["carver_v"]["ssvc_decision_tree"]["tree_id"], "certcc_deployer_1_0_0")
        self.assertEqual(res["deploy"]["carver_v"]["ssvc_decision_tree"]["human_impact_tree_id"], "certcc_human_impact_1_0_0")
        self.assertEqual(res["deploy"]["carver_v"]["ssvc_decision_tree"]["exposure"], "open")
        self.assertEqual(res["deploy"]["carver_v"]["ssvc_decision_tree"]["human_impact"], "low")
        self.assertEqual(
            res["deploy"]["carver_v"]["ssvc_decision_tree"]["input_provenance"]["exposure_source"],
            "system_exposure_flag",
        )

        self.assertEqual(res["deployHi"]["carver_v"]["ssvc_decision"], "OUT-OF-CYCLE")
        self.assertIsNone(res["deployHi"]["carver_v"]["gov_cisa_ssvc_decision"])
        self.assertEqual(res["deployHi"]["carver_v"]["ssvc_decision_tree"]["safety_impact"], "critical")
        self.assertEqual(res["deployHi"]["carver_v"]["ssvc_decision_tree"]["human_impact"], "high")
        self.assertEqual(
            res["deployHi"]["carver_v"]["ssvc_decision_tree"]["input_provenance"]["safety_impact_source"],
            "operator_explicit",
        )

        self.assertEqual(res["deployMf"]["carver_v"]["ssvc_decision"], "IMMEDIATE")
        self.assertIsNone(res["deployMf"]["carver_v"]["gov_cisa_ssvc_decision"])
        self.assertEqual(res["deployMf"]["carver_v"]["ssvc_decision_tree"]["mission_impact"], "mission_failure")
        self.assertEqual(res["deployMf"]["carver_v"]["ssvc_decision_tree"]["human_impact"], "very high")
        self.assertEqual(
            res["deployMf"]["carver_v"]["ssvc_decision_tree"]["input_provenance"]["mission_impact_source"],
            "operator_explicit",
        )

        # Deprecated 0.3.x deployer-legacy role removed in 0.4.0 -> HTTP 400
        self.assertEqual(res["legacyStatus"], 400)
        self.assertEqual(res["badStatus"], 400)
        self.assertEqual(res["badSafetyStatus"], 400)
        self.assertEqual(res["badExpStatus"], 400)
        self.assertEqual(res["badMissionStatus"], 400)

    def test_triage_url_hydration_shareable_link_and_ledger_permalink_anchors(self) -> None:
        res = _run_node_harness("""
const env = {
  APP_VERSION: "0.3.0",
  DB: { prepare: () => ({ bind() { return this; }, first: async () => null, all: async () => ({ results: [] }), run: async () => ({}) }) },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };
const rTriage = await worker.fetch(new Request("https://deltat.dev/triage"), env, ctx);
const triageHtml = await rTriage.text();
const rLedger = await worker.fetch(new Request("https://deltat.dev/ledger"), env, ctx);
const ledgerHtml = await rLedger.text();
console.log(JSON.stringify({
  triageStatus: rTriage.status,
  ledgerStatus: rLedger.status,
  hasCopyBtn: triageHtml.includes("Copy Shareable Link") && triageHtml.includes("history.replaceState"),
  hasRoleSelect: triageHtml.includes('id="f-role"') && triageHtml.includes('value="deployer"'),
  hasMissionImpactSelect: triageHtml.includes('id="f-mission-impact"') && triageHtml.includes('value="mission_failure"'),
  hasFullHydration: triageHtml.includes("sp.has('ssvc_role')") && triageHtml.includes("sp.has('mission_impact')") && triageHtml.includes("sp.has('waf')") && triageHtml.includes("sp.has('cwe')"),
  hasLedgerPermLink: ledgerHtml.includes("'/cve/' + encodeURIComponent(x.entry_id)"),
}));
""")
        self.assertEqual(res["triageStatus"], 200)
        self.assertEqual(res["ledgerStatus"], 200)
        self.assertTrue(res["hasCopyBtn"])
        self.assertTrue(res["hasRoleSelect"])
        self.assertTrue(res["hasMissionImpactSelect"])
        self.assertTrue(res["hasFullHydration"])
        self.assertTrue(res["hasLedgerPermLink"])

    def test_same_origin_observatory_pixel_beacons_across_all_pages(self) -> None:
        res = _run_node_harness("""
const env = {
  APP_VERSION: "0.3.0",
  DB: {
    prepare: (sql) => ({
      bind() { return this; },
      first: async () => sql.includes("historical_ledger") ? {
        entry_id: "CVE-2025-29927",
        year: 2025,
        cwe: "CWE-287",
        cvss_version: "3.1",
        cvss_base: 9.1,
        cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        epss: 0.42,
        in_kev: 1,
        ransomware: 0,
        carver_prod: 26,
        vector_prod: "CARVER-V:1.0/C:4/A:5/R:4/V:5/E:4/Rz:4/MT:4",
        ssvc_prod: "ACT",
        ooda_prod: "INSIDE",
        dt_prod_human: "+3h",
        carver_hva: 28,
        ssvc_hva: "ACT",
        ooda_hva: "BEHIND",
        dt_hva_human: "-9d",
        title: "Next.js Middleware Bypass",
        summary: "Middleware auth bypass",
      } : null,
      all: async () => ({ results: [] }),
      run: async () => ({}),
    }),
  },
};
const ctx = { waitUntil(p) { p.catch(() => {}); } };
const pages = ["/", "/triage", "/ledger", "/docs", "/cve/CVE-2025-29927"];
const checks = [];
for (const p of pages) {
  const r = await worker.fetch(new Request("https://deltat.dev" + p), env, ctx);
  const html = await r.text();
  const enc = encodeURIComponent(p);
  checks.push({
    path: p,
    status: r.status,
    hasImg: html.includes(`/_dt/pulse.gif?p=${enc}&amp;m=img`),
    hasCss: html.includes(`/_dt/grid.gif?p=${enc}&m=css`),
    hasPreload: html.includes(`/_dt/mark.gif?p=${enc}&amp;m=preload`),
  });
}
const pix = await worker.fetch(new Request("https://deltat.dev/_dt/pulse.gif?p=%2Ftriage&m=img"), env, ctx);
const pixBytes = new Uint8Array(await pix.arrayBuffer());
console.log(JSON.stringify({
  checks,
  pixStatus: pix.status,
  pixCt: pix.headers.get("content-type"),
  pixCc: pix.headers.get("cache-control"),
  pixLen: pixBytes.byteLength,
}));
""")
        for item in res["checks"]:
            self.assertEqual(item["status"], 200, item["path"])
            self.assertTrue(item["hasImg"], item["path"])
            self.assertTrue(item["hasCss"], item["path"])
            self.assertTrue(item["hasPreload"], item["path"])
        self.assertEqual(res["pixStatus"], 200)
        self.assertEqual(res["pixCt"], "image/gif")
        self.assertIn("no-store", res["pixCc"])
        self.assertEqual(res["pixLen"], 43)


if __name__ == "__main__":
    unittest.main()
