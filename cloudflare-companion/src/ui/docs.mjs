// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ThatRetiredDude
// Docs, CLI, Fusion Center & Edge API Reference (/docs)

import { escXml, normalizeSafeOrigin, renderPage } from "./layout.mjs";

const DOCS_CSS = `
  .page-head { padding: 34px 0 22px; }
  .docs-layout {
    display: grid;
    grid-template-columns: 230px minmax(0, 1fr);
    gap: 28px;
    align-items: start;
  }
  @media (max-width: 860px) {
    .docs-layout { grid-template-columns: minmax(0, 1fr); }
    .docs-toc { position: static !important; }
  }
  .docs-toc {
    position: sticky;
    top: 82px;
    background: var(--bg-elev);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px;
  }
  .docs-toc h2 {
    font-family: var(--mono);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    margin-bottom: 10px;
  }
  .docs-toc ul { list-style: none; display: flex; flex-direction: column; gap: 6px; }
  .docs-toc a {
    display: block;
    font-size: 13.5px;
    color: var(--text-2);
    padding: 5px 8px;
    border-radius: 6px;
  }
  .docs-toc a:hover { background: rgba(56, 189, 248, 0.1); color: var(--cyan); }
  .docs-body { display: flex; flex-direction: column; gap: 22px; min-width: 0; }
  .doc-card h2 {
    font-size: 21px;
    font-weight: 800;
    letter-spacing: -0.02em;
    color: var(--text);
    margin-bottom: 10px;
    scroll-margin-top: 84px;
  }
  .doc-card h3 {
    font-family: var(--mono);
    font-size: 13px;
    color: var(--cyan);
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin: 18px 0 8px;
  }
  .doc-card p { font-size: 14.5px; color: var(--text-2); margin-bottom: 12px; }
  .glossary-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
  }
  @media (max-width: 680px) { .glossary-grid { grid-template-columns: minmax(0, 1fr); } }
  .gloss-item {
    background: var(--bg-well);
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 12px 14px;
  }
  .gloss-term { font-family: var(--mono); font-size: 13px; font-weight: 700; color: var(--cyan); margin-bottom: 4px; }
  .gloss-def { font-size: 13px; color: var(--text-2); line-height: 1.5; }
  .endpoint-row {
    display: flex;
    align-items: baseline;
    gap: 10px;
    flex-wrap: wrap;
    padding: 10px 0;
    border-bottom: 1px solid #18233a;
    font-size: 13.5px;
  }
  .endpoint-row:last-child { border-bottom: none; }
  .http-verb {
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 800;
    padding: 2px 7px;
    border-radius: 5px;
    min-width: 48px;
    text-align: center;
  }
  .verb-get { background: rgba(52, 211, 153, 0.16); color: var(--green); }
  .verb-post { background: rgba(56, 189, 248, 0.16); color: var(--cyan); }
  .verb-priv { background: rgba(251, 191, 36, 0.16); color: var(--amber); }
`;

export function renderDocsPage(origin) {
  const safeOrigin = escXml(normalizeSafeOrigin(origin));
  const bodyHtml = `
<section class="page-head">
  <div class="container">
    <div class="eyebrow">Documentation &amp; Reference</div>
    <h1 class="section-title" style="margin-bottom:8px;">Delta t Operator Manual &amp; Edge API</h1>
    <p class="section-lead" style="margin-bottom:0;">
      Everything you need to install <code>delta-t</code>, understand the time-margin math, wire CI/CD policy gates, run the local Exploit-Chain Fusion Center, or query the <code>deltat.dev</code> Cloudflare Edge API.
    </p>
  </div>
</section>

<section style="padding-bottom:36px;">
  <div class="container">
    <div class="docs-layout">
      <aside class="docs-toc" aria-label="Documentation sections">
        <h2>On This Page</h2>
        <ul>
          <li><a href="#install">1. Installation</a></li>
          <li><a href="#math">2. Math &amp; Glossary</a></li>
          <li><a href="#cli">3. CLI &amp; Exit Codes</a></li>
          <li><a href="#fusion">4. Fusion Center (BYO-LLM)</a></li>
          <li><a href="#ci">5. GitHub Action &amp; SARIF</a></li>
          <li><a href="#api">6. Edge API, Badges &amp; R2 Vault</a></li>
          <li><a href="#links">7. Full Wiki &amp; Standards</a></li>
        </ul>
      </aside>

      <div class="docs-body">
        <article class="card doc-card" id="install">
          <h2>1. Installation (Zero External Dependencies)</h2>
          <p><code>delta-t</code> uses pure Python <code>&gt;= 3.10</code> standard library only — zero third-party packages, zero compiled C extensions, and zero default outbound telemetry. Both <code>delta-t</code> and legacy <code>carver-v</code> commands are installed.</p>
          <div class="code-block">
            <div class="code-head"><span>macOS &amp; Linux — Homebrew (Recommended)</span><button class="copy-btn" type="button" data-copy-target="doc-install-brew">Copy</button></div>
            <pre class="code-pre"><code id="doc-install-brew">brew install ThatRetiredDude/tap/delta-t
delta-t --version</code></pre>
          </div>
          <div class="code-block" style="margin-top:12px;">
            <div class="code-head"><span>macOS, Linux &amp; Windows — uv / pipx / pip (GitHub Release Wheel)</span><button class="copy-btn" type="button" data-copy-target="doc-install-wheel">Copy</button></div>
            <pre class="code-pre"><code id="doc-install-wheel">uv tool install https://github.com/ThatRetiredDude/delta-t/releases/download/v0.4.4/delta_t-0.4.4-py3-none-any.whl
# Or: pipx install https://github.com/ThatRetiredDude/delta-t/releases/download/v0.4.4/delta_t-0.4.4-py3-none-any.whl
# Or: python -m pip install https://github.com/ThatRetiredDude/delta-t/releases/download/v0.4.4/delta_t-0.4.4-py3-none-any.whl</code></pre>
          </div>
          <div class="code-block" style="margin-top:12px;">
            <div class="code-head"><span>From Source (Contributors / dev Branch)</span><button class="copy-btn" type="button" data-copy-target="doc-install">Copy</button></div>
            <pre class="code-pre"><code id="doc-install">git clone https://github.com/ThatRetiredDude/delta-t.git
cd delta-t
python -m pip install -e .
delta-t --version</code></pre>
          </div>
        </article>

        <article class="card doc-card" id="math">
          <h2>2. Core Math &amp; Plain-English Glossary</h2>
          <p>Vulnerability defense is a two-clock race: <code>Δt = τ_A − τ_D</code> and <code>ρ = τ_A / τ_D</code>. Every acronym you see on <code>deltat.dev</code> explained in plain English:</p>
          <div class="glossary-grid">
            <div class="gloss-item">
              <div class="gloss-term">τ_A (Adversary Time Constant)</div>
              <div class="gloss-def">Estimated minutes for an attacker to reach and weaponize the flaw, interpolated from Accessibility (<code>A</code>), Vulnerability (<code>V</code>), and Recognizability (<code>Rz</code>). Active CISA KEV compresses to <code>30m</code>; Ransomware KEV compresses to <code>15m</code>.</div>
            </div>
            <div class="gloss-item">
              <div class="gloss-term">τ_D (Defender Time Constant)</div>
              <div class="gloss-def">Estimated minutes to ship an <strong>80% containment guardrail</strong> (WAF rule, feature flag, IAM clamp, CI canary hotfix) — mapped directly from <code>MT:1–5</code> (<code>15m</code> to <code>30d</code>).</div>
            </div>
            <div class="gloss-item">
              <div class="gloss-term">INSIDE / CONTESTED / BEHIND (ρ)</div>
              <div class="gloss-def"><code>INSIDE</code> (<code>ρ ≥ 1.5x</code>): defender beats attacker clock. <code>CONTESTED</code> (<code>0.67x–1.5x</code>): ship guardrail now. <code>BEHIND</code> (<code>ρ &lt; 0.67x</code>): attacker operates inside your OODA loop.</div>
            </div>
            <div class="gloss-item">
              <div class="gloss-term">SSVC (Coordinator v2.0.3 &amp; Deployer v1.0.0)</div>
              <div class="gloss-def">Official 36-row CISA Coordinator tree (<code>ACT/ATTEND/TRACK*/TRACK</code>) and 72-row CERT/CC Deployer tree (<code>IMMEDIATE/OUT-OF-CYCLE/SCHEDULED/DEFER</code>) with 16-row composite Human Impact (<code>safety_impact × mission_impact</code>). JSON always emits role-neutral <code>carver_v.ssvc_decision</code> plus per-factor <code>input_provenance</code>; <code>gov_cisa_ssvc_decision</code> is Coordinator-only (<code>null</code> for Deployer).</div>
            </div>
            <div class="gloss-item">
              <div class="gloss-term">mt_evidence_level (5 Canonical Tiers)</div>
              <div class="gloss-def">Every assessment reports its Mitigation Tempo provenance using the canonical 5-tier vocabulary: <code>static</code> → <code>configured</code> → <code>tested</code> → <code>operational-measured</code> → <code>effectiveness-verified</code>. Static repo inspection caps at <code>static</code>; <code>effectiveness-verified</code> requires explicit <code>--eta</code> and <code>--mt-evidence-ref</code>. Org overrides in <code>.delta-t.toml</code> apply only via explicit <code>--config</code> (never auto-loaded from untrusted repos).</div>
            </div>
            <div class="gloss-item">
              <div class="gloss-term">14d Activity Prior (η = 80% assumed)</div>
              <div class="gloss-def">Uses EPSS hazard rate <code>λ_day = -ln(1 - EPSS) / 30</code> as a constant-hazard population exploitation-activity prior over 14 days. <code>η ∈ [0, 1]</code> (default assumed <code>0.80</code>, customizable via <code>--eta</code>) is the fractional post-guardrail hazard reduction factor for <code>t &gt; τ_D</code> (residual hazard <code>(1 − η)λ</code>; not an asset-specific breach probability).</div>
            </div>
            <div class="gloss-item">
              <div class="gloss-term">CBS (Numeric-Only CVSS Base Score)</div>
              <div class="gloss-def">When only a bare number (e.g. <code>8.8</code> or legacy CVSS v2.0) exists without a vector string, Delta t emits <code>CBS:8.8/MT:4</code> instead of fabricating vector letters.</div>
            </div>
          </div>
        </article>

        <article class="card doc-card" id="cli">
          <h2>3. CLI Subcommands &amp; Policy Exit Codes</h2>
          <p>All six CLI subcommands support deterministic machine-readable outputs (<code>--format text|json|markdown|sarif</code>) and CI-friendly exit codes.</p>
          <div class="table-wrap">
            <table class="data-tbl">
              <thead>
                <tr><th>Command</th><th>What It Does</th><th>Exit Codes</th></tr>
              </thead>
              <tbody>
                <tr><td class="nowrap"><code>delta-t assess</code></td><td>Score one CVE, GHSA, CWE+CVSS, or Bugcrowd VRT against a repo/subpath</td><td class="nowrap"><code>0</code> ok · <code>1</code> err · <code>2</code> gate</td></tr>
                <tr><td class="nowrap"><code>delta-t batch</code></td><td>Ingest Trivy, Grype, OSV-Scanner, Dependabot, pip-audit, or SARIF; prune devDeps</td><td class="nowrap"><code>0</code> ok · <code>1</code> err · <code>2</code> gate</td></tr>
                <tr><td class="nowrap"><code>delta-t manual</code></td><td>Evaluate an explicit 7-axis <code>CARVER-V</code> + <code>MT</code> vector (<code>1–5</code>)</td><td class="nowrap"><code>0</code> ok · <code>1</code> err</td></tr>
                <tr><td class="nowrap"><code>delta-t ingest</code></td><td>Store finding (<code>v1</code>) in local Fusion Center SQLite; auto-fuse every <code>N</code></td><td class="nowrap"><code>0</code> ok · <code>1</code> err · <code>3</code> escalated</td></tr>
                <tr><td class="nowrap"><code>delta-t fuse</code></td><td>Run LLM-gated exploit-chain fusion; rewrite <code>v1 → v2</code> + Bold Red Alert</td><td class="nowrap"><code>0</code> ok · <code>1</code> err · <code>3</code> escalated</td></tr>
                <tr><td class="nowrap"><code>delta-t ledger</code></td><td>Query stored submissions, immutable revision diffs, and verified chains</td><td class="nowrap"><code>0</code> ok · <code>1</code> err</td></tr>
              </tbody>
            </table>
          </div>
        </article>

        <article class="card doc-card" id="fusion">
          <h2>4. Local-First Fusion Center &amp; BYO-API LLM</h2>
          <p>Organizes incoming bug-bounty or AppSec submissions locally in SQLite (<code>company → app → repo → surface</code>) with zero mandatory cloud dependency. Only LLM-verified exploit chains (<code>confidence ≥ 0.75</code>) can rewrite a report from <code>v1 → v2</code>, and the LLM never chooses scores.</p>
          <div class="table-wrap">
            <table class="data-tbl">
              <thead>
                <tr><th>Provider (<code>--llm</code>)</th><th>Default Wire Style</th><th><code>.env</code> Key</th><th><code>--llm-effort</code> Mapping</th></tr>
              </thead>
              <tbody>
                <tr><td><code>anthropic</code></td><td><code>anthropic</code> (<code>/v1/messages</code>)</td><td><code>ANTHROPIC_API_KEY</code></td><td>Extended Thinking <code>budget_tokens</code> (1024..8192)</td></tr>
                <tr><td><code>openai</code></td><td><code>openai-chat</code> / <code>openai-responses</code></td><td><code>OPENAI_API_KEY</code></td><td><code>reasoning_effort</code> / <code>reasoning.effort</code></td></tr>
                <tr><td><code>deepseek</code></td><td><code>openai-chat</code> / <code>anthropic</code></td><td><code>DEEPSEEK_API_KEY</code></td><td>Selects <code>deepseek-reasoner</code> + strips <code>&lt;think&gt;</code></td></tr>
                <tr><td><code>gemini</code></td><td><code>gemini</code> (<code>:generateContent</code>)</td><td><code>GEMINI_API_KEY</code></td><td><code>thinkingConfig.thinkingBudget</code></td></tr>
                <tr><td><code>ollama</code></td><td><code>openai-chat</code></td><td><code>OLLAMA_HOST</code></td><td>Local models (<code>llama3.1</code>, <code>deepseek-r1</code>)</td></tr>
                <tr><td><code>custom</code></td><td>Any of the 4 wire styles</td><td><code>DELTA_T_LLM_URL</code></td><td>Works with LiteLLM, AI Gateway, proxies</td></tr>
              </tbody>
            </table>
          </div>
        </article>

        <article class="card doc-card" id="ci">
          <h2>5. Reusable GitHub Action &amp; 2D Policy Gates</h2>
          <p>Separate regulatory urgency (<code>fail-on-ssvc: ACT</code>) from operational clock deficit (<code>fail-on-tempo: BEHIND</code>), upload SARIF v2.1.0 to GitHub Code Scanning, and post sticky PR triage summaries.</p>
          <div class="code-block">
            <div class="code-head"><span>.github/workflows/delta-t.yml</span><button class="copy-btn" type="button" data-copy-target="doc-gha">Copy YAML</button></div>
            <pre class="code-pre"><code id="doc-gha">- name: Evaluate Δt, CARVER-V &amp; CISA SSVC
  uses: ThatRetiredDude/delta-t@main
  with:
    target-repo: "."
    scanner-report: "trivy-results.json"
    exposure: "internet"
    mission-tier: "prod"
    comment: "true"
    sarif-file: "delta-t.sarif"
    fail-on-ssvc: "ACT"
    fail-on-tempo: "BEHIND"</code></pre>
          </div>
        </article>

        <article class="card doc-card" id="api">
          <h2>6. Cloudflare Edge API, SVG Badges &amp; Private R2 Vault</h2>
          <p>The core CLI never phones home by default. Teams can opt into <code>${safeOrigin}</code> for sub-5ms D1 threat-intel lookups (eliminating NVD rate-limit waits), dynamic README SVG badges, historical ledger queries, or a private key-gated R2 artifact vault.</p>

          <h3>Public Endpoints</h3>
          <div>
            <div class="endpoint-row"><span class="http-verb verb-get">GET</span><code>/api/v1/health</code><span style="color:var(--muted);">Live D1 counts (ledger, KEVs, EPSS, advisories) &amp; R2 vault lock status</span></div>
            <div class="endpoint-row"><span class="http-verb verb-get">GET</span><code>/api/v1/assess?repo=owner/repo&amp;cve=CVE-...</code><span style="color:var(--muted);">Run live Δt, CARVER-V &amp; SSVC triage (<code>GET</code> query or <code>POST</code> JSON; supports <code>ssvc_role=coordinator|deployer</code>, <code>ssvc_exposure=auto|small|controlled|open</code>, <code>safety_impact</code>, <code>mission_impact=auto|degraded|mef_support_crippled|mef_failure|mission_failure</code>, <code>contact_observed=true|false</code>, and <code>clock_origin=unknown|defect-introduction|private-discovery|public-disclosure|contact-observed</code>; emits <code>schema_version: "carver-v/1.1-draft"</code>, role-neutral <code>carver_v.ssvc_decision</code>, and <code>ssvc_decision_tree.input_provenance</code>)</span></div>
            <div class="endpoint-row"><span class="http-verb verb-get">GET</span><code>/api/v1/intel/:id</code><span style="color:var(--muted);">Sub-5ms D1 KEV + EPSS + Advisory lookup for a CVE or GHSA</span></div>
            <div class="endpoint-row"><span class="http-verb verb-post">POST</span><code>/api/v1/intel/batch</code><span style="color:var(--muted);">Batch D1 lookup up to 200 CVEs in one round-trip (used by <code>--intel-mirror</code>)</span></div>
            <div class="endpoint-row"><span class="http-verb verb-get">GET</span><code>/api/v1/ledger/search?q=...&amp;tag=...</code><span style="color:var(--muted);">FTS5 + B-tree search across 428,094 historical CVEs &amp; VRTs</span></div>
            <div class="endpoint-row"><span class="http-verb verb-get">GET</span><code>/api/v1/ledger/:id</code><span style="color:var(--muted);">Fetch full dual-posture historical record for a CVE or VRT ID</span></div>
            <div class="endpoint-row"><span class="http-verb verb-get">GET</span><code>/badge/:owner/:repo/:cve.svg</code><span style="color:var(--muted);">Dynamic SVG tempo &amp; SSVC shield badge for READMEs and PRs</span></div>
          </div>

          <h3>Private R2 Vault (Why It Says "Locked / Key-Gated")</h3>
          <p><code>delta-t-vault</code> is an encrypted private Cloudflare R2 bucket with public <code>r2.dev</code> access disabled — used to archive 6-hour CISA KEV snapshots and signed SARIF/calibration bundles. All requests to <code>/api/v1/vault/*</code> require <code>Authorization: Bearer &lt;VAULT_ACCESS_KEY&gt;</code> verified with constant-time Web Crypto SHA-256 <code>timingSafeEqual</code>.</p>

          <div class="code-block">
            <div class="code-head"><span>Example Edge API &amp; CLI Mirror Calls</span><button class="copy-btn" type="button" data-copy-target="doc-curl">Copy</button></div>
            <pre class="code-pre"><code id="doc-curl"># Query the live Edge Assessment API directly:
curl -s "${safeOrigin}/api/v1/assess?repo=vercel/next.js&amp;cve=CVE-2025-29927&amp;exposure=internet&amp;mission_tier=prod" | jq .delta_t

# Search Silent Killers in the 428k historical ledger:
curl -s "${safeOrigin}/api/v1/ledger/search?tag=silent_killer&amp;limit=5" | jq '.items[] | {entry_id, cvss_base, ssvc_prod, dt_prod_human}'

# Accelerate local CLI assessments using the D1 mirror (zero NVD rate limits):
delta-t assess --repo vercel/next.js --cve CVE-2025-29927 --intel-mirror ${safeOrigin}</code></pre>
          </div>
        </article>

        <article class="card doc-card" id="links">
          <h2>7. Operational Doctrine, Operator Wiki, Formal Standard &amp; Security</h2>
          <p>Looking for our core operational assumptions and <code>t_0</code> OODA clock doctrine, full CVSS v4.0 MacroVector equations, or the Draft 2020-12 JSON Schema? Dive into the repository documentation:</p>
          <div style="display:flex;flex-wrap:wrap;gap:10px;margin-top:8px;">
            <a class="btn btn-primary" href="https://github.com/ThatRetiredDude/delta-t/blob/main/DOCTRINE.md" target="_blank" rel="noopener noreferrer">DOCTRINE.md ↗</a>
            <a class="btn btn-secondary" href="https://github.com/ThatRetiredDude/delta-t/wiki" target="_blank" rel="noopener noreferrer">GitHub Operator Wiki ↗</a>
            <a class="btn btn-secondary" href="https://github.com/ThatRetiredDude/delta-t/blob/main/SPEC.md" target="_blank" rel="noopener noreferrer">SPEC.md ↗</a>
            <a class="btn btn-secondary" href="https://github.com/ThatRetiredDude/delta-t/blob/main/schemas/carver-v-1.0.schema.json" target="_blank" rel="noopener noreferrer">JSON Schema ↗</a>
            <a class="btn btn-secondary" href="https://github.com/ThatRetiredDude/delta-t/blob/main/SECURITY.md" target="_blank" rel="noopener noreferrer">SECURITY.md ↗</a>
          </div>
        </article>
      </div>
    </div>
  </div>
</section>
`;

  return renderPage({
    activeNav: "docs",
    title: "Docs, CLI Reference & Edge API — Δt (delta-t)",
    description:
      "Complete guide to Δt (delta-t): installation, time-margin math, CARVER-V, Mitigation Tempo (/MT), Fusion Center BYO-LLM, GitHub Action, and Cloudflare Edge API.",
    canonicalPath: "/docs",
    origin,
    extraCss: DOCS_CSS,
    bodyHtml,
  });
}
