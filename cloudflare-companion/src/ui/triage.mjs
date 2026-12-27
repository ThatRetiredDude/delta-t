// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ThatRetiredDude
// Live Edge Triage Calculator (/triage) — Interactive Δt / CARVER-V / SSVC scorecard & Recent CISA KEV Catalog

import { escXml, normalizeSafeOrigin, renderPage } from "./layout.mjs";

const TRIAGE_CSS = `
  .page-head { padding: 34px 0 24px; }
  .triage-grid {
    display: grid;
    grid-template-columns: minmax(0, 390px) minmax(0, 1fr);
    gap: 20px;
    align-items: start;
  }
  @media (max-width: 920px) {
    .triage-grid { grid-template-columns: minmax(0, 1fr); }
  }
  .presets { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
  .kpis {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 10px;
    margin-bottom: 16px;
  }
  @media (max-width: 680px) {
    .kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  .kpi {
    background: var(--bg-well);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 13px;
    min-width: 0;
  }
  .kpi-lbl { font-family: var(--mono); font-size: 10.5px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .kpi-val { font-family: var(--mono); font-size: 20px; font-weight: 800; margin: 3px 0 2px; word-break: break-word; }
  .kpi-sub { font-family: var(--mono); font-size: 11px; color: var(--muted); }

  .clock-panel {
    background: var(--bg-well);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
    margin-bottom: 14px;
  }
  .clock-line { display: flex; align-items: center; gap: 10px; margin: 8px 0; font-family: var(--mono); font-size: 12px; }
  .clock-lbl { width: 130px; flex-shrink: 0; color: var(--text-2); }
  .clock-bar-wrap { flex: 1; height: 10px; background: #141e33; border-radius: 999px; overflow: hidden; }
  .clock-bar-a { height: 100%; border-radius: 999px; background: linear-gradient(90deg, #ef4444, #f97316); }
  .clock-bar-d { height: 100%; border-radius: 999px; background: linear-gradient(90deg, #0ea5e9, #34d399); }
  .clock-dur { width: 64px; text-align: right; font-weight: 700; flex-shrink: 0; }
  @media (max-width: 520px) { .clock-lbl { width: 92px; font-size: 11px; } }

  .axes-strip {
    display: grid;
    grid-template-columns: repeat(7, minmax(0, 1fr));
    gap: 8px;
    margin-bottom: 14px;
  }
  @media (max-width: 680px) { .axes-strip { grid-template-columns: repeat(4, minmax(0, 1fr)); } }
  .axis-pill {
    background: var(--bg-well);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 6px;
    text-align: center;
    font-family: var(--mono);
  }
  .axis-pill .ak { font-size: 10.5px; color: var(--muted); }
  .axis-pill .av { font-size: 15px; font-weight: 800; color: var(--text); margin-top: 2px; }

  .action-callout {
    background: rgba(56, 189, 248, 0.08);
    border: 1px solid rgba(56, 189, 248, 0.32);
    border-radius: 10px;
    padding: 13px 15px;
    margin-bottom: 14px;
    font-size: 13.5px;
  }
  .vec-box {
    background: var(--bg-well);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 14px;
    font-family: var(--mono);
    font-size: 12px;
    color: #fde68a;
    display: flex;
    flex-direction: column;
    gap: 9px;
  }
  .vec-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }
  .vec-val { overflow-x: auto; max-width: 100%; word-break: break-all; }
  .context-toast {
    display: none;
    margin-bottom: 14px;
    padding: 10px 14px;
    border-radius: 9px;
    background: rgba(251, 191, 36, 0.1);
    border: 1px solid rgba(251, 191, 36, 0.35);
    color: #fde68a;
    font-size: 13px;
  }
  .context-toast.show { display: block; }

  details.faq {
    background: var(--bg-elev);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 13px 16px;
    margin-bottom: 10px;
  }
  details.faq summary {
    cursor: pointer;
    font-weight: 600;
    font-size: 14.5px;
    color: var(--text);
  }
  details.faq p {
    margin-top: 9px;
    font-size: 13.5px;
    color: var(--text-2);
    line-height: 1.55;
  }
`;

export function renderTriagePage(origin) {
  const cleanOrigin = normalizeSafeOrigin(origin);
  const safeOrigin = escXml(cleanOrigin);
  const bodyHtml = `
<section class="page-head">
  <div class="container">
    <div class="eyebrow">Live Edge Calculator</div>
    <h1 class="section-title" style="margin-bottom:8px;">Live Vulnerability Tempo Triage</h1>
    <p class="section-lead" style="margin-bottom:0;">
      Enter any CVE/GHSA (or Bugcrowd VRT) plus your target GitHub repository. Cloudflare Edge queries D1 for live CISA KEV + FIRST EPSS (&lt;5ms) and inspects the repo's CI workflows, tests, and gateway configs to compute your <strong>Mitigation Tempo (<code>MT</code>)</strong>, <strong>Clock Margin (<code>Δt</code>)</strong>, and <strong>CISA SSVC</strong> decision.
    </p>
  </div>
</section>

<section style="padding-bottom:28px;">
  <div class="container">
    <div id="context-toast" class="context-toast" role="status"></div>

    <div class="triage-grid">
      <div class="card">
        <div class="card-title">
          <span>Assessment Inputs</span>
          <button class="btn-sm" id="copy-link-btn" type="button">Copy Shareable Link</button>
        </div>

        <div style="font-size:12px;color:var(--muted);margin-bottom:8px;font-family:var(--mono);">Quick Presets:</div>
        <div class="presets">
          <button class="btn-sm" type="button" data-preset="nextjs">Next.js CVE-2025-29927</button>
          <button class="btn-sm" type="button" data-preset="xz">XZ CVE-2024-3094</button>
          <button class="btn-sm" type="button" data-preset="requests">Requests CVE-2023-32681</button>
          <button class="btn-sm" type="button" data-preset="flask">Flask CVE-2023-30861</button>
          <button class="btn-sm" type="button" data-preset="vrt">Bugcrowd VRT P2 (HVA)</button>
        </div>

        <label class="field-lbl" for="f-repo">Target GitHub Repository (owner/repo)</label>
        <input class="ctrl" id="f-repo" value="vercel/next.js" placeholder="e.g. owner/repo">
        <div class="field-hint">Inspected live for CI workflows, test suites, and WAF/gateway configs to estimate your repo's <code>MT:1–5</code> speed.</div>

        <label class="field-lbl" for="f-cve">CVE or GHSA ID</label>
        <input class="ctrl" id="f-cve" value="CVE-2025-29927" placeholder="e.g. CVE-2025-29927 or GHSA-...">
        <div class="field-hint">Queries Cloudflare D1 KEV + EPSS + Advisories in &lt;5ms (with live GHSA/NVD fallback).</div>

        <label class="field-lbl" for="f-vrt">Or Bugcrowd VRT Priority (pre-CVE / pentest)</label>
        <select class="ctrl" id="f-vrt">
          <option value="">— None (use CVE / CVSS) —</option>
          <option value="P1">P1 — Critical</option>
          <option value="P2">P2 — High</option>
          <option value="P3">P3 — Medium</option>
          <option value="P4">P4 — Low</option>
          <option value="P5">P5 — Informational</option>
        </select>

        <label class="field-lbl" for="f-cwe">Optional CWE ID</label>
        <input class="ctrl" id="f-cwe" placeholder="Auto-filled from D1/GHSA — e.g. CWE-89">

        <label class="field-lbl" for="f-cvss">Optional CVSS Vector or Numeric Score (CBS)</label>
        <input class="ctrl" id="f-cvss" placeholder="Auto-filled from D1/GHSA — or enter 8.8 / CVSS:4.0/...">
        <div class="field-hint"><code>CBS</code> = honest numeric CVSS Base Score when no vector string is available.</div>

        <div class="grid-2" style="gap:10px;">
          <div>
            <label class="field-lbl" for="f-exp">Network Exposure</label>
            <select class="ctrl" id="f-exp">
              <option value="internet" selected>internet</option>
              <option value="auth-internet">auth-internet</option>
              <option value="internal">internal</option>
              <option value="airgapped">airgapped</option>
            </select>
          </div>
          <div>
            <label class="field-lbl" for="f-tier">Mission Tier</label>
            <select class="ctrl" id="f-tier">
              <option value="hvasset">hvasset (Federal HVA)</option>
              <option value="prod" selected>prod</option>
              <option value="internal">internal</option>
              <option value="sandbox">sandbox</option>
              <option value="auto">auto (CARVER C inferred)</option>
            </select>
          </div>
        </div>

        <div class="grid-2" style="gap:10px;">
          <div>
            <label class="field-lbl" for="f-data">Data Sensitivity</label>
            <select class="ctrl" id="f-data">
              <option value="standard" selected>standard</option>
              <option value="secrets-pii">secrets-pii</option>
              <option value="regulated">regulated</option>
              <option value="public">public</option>
            </select>
          </div>
          <div>
            <label class="field-lbl" for="f-role">SSVC Decision Tree Role</label>
            <select class="ctrl" id="f-role">
              <option value="coordinator" selected>CISA Coordinator (v2.0.3 · 36-row)</option>
              <option value="deployer">CERT/CC Deployer (v1.0.0 · 72-row)</option>
            </select>
          </div>
        </div>

        <div class="grid-2" style="gap:10px;">
          <div>
            <label class="field-lbl" for="f-safety">Safety Impact (Deployer HI)</label>
            <select class="ctrl" id="f-safety">
              <option value="auto" selected>auto (negligible / CVSS4 S:P)</option>
              <option value="negligible">negligible (none)</option>
              <option value="marginal">marginal (minor)</option>
              <option value="critical">critical (major)</option>
              <option value="catastrophic">catastrophic</option>
            </select>
          </div>
          <div>
            <label class="field-lbl" for="f-ssvc-exp">SSVC Exposure (Deployer)</label>
            <select class="ctrl" id="f-ssvc-exp">
              <option value="auto" selected>auto (from Network Exposure)</option>
              <option value="small">small</option>
              <option value="controlled">controlled</option>
              <option value="open">open</option>
            </select>
          </div>
        </div>

        <div>
          <label class="field-lbl" for="f-mission-impact">Mission Impact (Deployer HI)</label>
          <select class="ctrl" id="f-mission-impact">
            <option value="auto" selected>auto (from Mission Tier / CARVER C)</option>
            <option value="degraded">degraded</option>
            <option value="mef_support_crippled">mef_support_crippled</option>
            <option value="mef_failure">mef_failure</option>
            <option value="mission_failure">mission_failure</option>
          </select>
        </div>

        <div style="display:flex;gap:14px;flex-wrap:wrap;margin-top:12px;font-family:var(--mono);font-size:12px;color:var(--text-2);">
          <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer;"><input type="checkbox" id="f-waf"> WAF / Flag</label>
          <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer;"><input type="checkbox" id="f-poc"> Public PoC</label>
          <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer;"><input type="checkbox" id="f-kev"> CISA KEV</label>
        </div>

        <button class="btn btn-primary" id="run-assess-btn" type="button" style="width:100%;margin-top:16px;">
          Compute Δt &amp; CISA SSVC
        </button>

        <div class="code-block" style="margin-top:14px;">
          <div class="code-head">
            <span>Run locally via CLI + D1 Mirror</span>
            <button class="copy-btn" type="button" data-copy-target="cli-mirror-cmd">Copy</button>
          </div>
          <pre class="code-pre" style="padding:10px 12px;font-size:11.5px;"><code id="cli-mirror-cmd">delta-t assess --repo vercel/next.js --cve CVE-2025-29927 --exposure internet --mission-tier prod --intel-mirror ${safeOrigin}</code></pre>
        </div>
      </div>

      <div class="card" id="result-card">
        <div class="card-title">
          <span>Operational Tempo Scorecard</span>
          <span class="badge-mini" id="score-target-badge">Evaluating…</span>
        </div>
        <div id="res-body" style="color:var(--muted);font-family:var(--mono);font-size:13px;">
          Running initial edge assessment…
        </div>
      </div>
    </div>
  </div>
</section>

<section class="section-tight section-border">
  <div class="container">
    <div class="card">
      <div class="card-title">
        <span>Recent Active CISA KEV Catalog (D1 Mirror)</span>
        <span style="font-size:11.5px;color:var(--muted);text-transform:none;font-weight:500;">Synced every 6h from CISA · Click "Test vs. Repo" to score against your target repo above</span>
      </div>
      <div class="table-wrap">
        <table class="data-tbl" id="kev-tbl">
          <thead>
            <tr>
              <th>CVE</th>
              <th>Vendor &amp; Product</th>
              <th>Added</th>
              <th>Ransomware</th>
              <th>EPSS</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody><tr><td colspan="6" style="color:var(--muted);">Loading recent CISA KEVs from D1…</td></tr></tbody>
        </table>
      </div>
    </div>
  </div>
</section>

<section class="section-tight">
  <div class="container">
    <div class="eyebrow">Reading The Scorecard</div>
    <h2 class="section-title" style="font-size:24px;margin-bottom:16px;">Quick Metric Explainer</h2>
    <details class="faq" open>
      <summary>Why can Clock Margin (Δt) be green INSIDE while CISA SSVC is red ACT?</summary>
      <p><strong>CISA SSVC (<code>ACT</code>)</strong> tells you <em>priority</em>: the vulnerability is actively exploited with high impact and demands immediate action. <strong>OODA Tempo (<code>INSIDE</code>)</strong> tells you <em>winnability</em>: your repo's verified 80% containment guardrail (e.g., <code>MT:5 · 15m</code> WAF rule) is fast enough to beat the adversary's clock (<code>τ_A = 30m</code>) <em>if you trigger it now</em>. If your repo were <code>MT:2 (10d)</code>, the same bug would show red <code>BEHIND</code>.</p>
    </details>
    <details class="faq">
      <summary>What does "14d Activity Prior (η=80%)" mean?</summary>
      <p>Using FIRST.org EPSS as a constant-hazard 30-day population exploitation-activity rate (<code>λ_day</code>), Delta t computes a modeled 14-day exploitation-activity prior if you wait for a full patch versus shipping an 80% containment guardrail (<code>η = 0.80</code>) at <code>τ_D</code>. Per FIRST.org, EPSS measures wild exploitation activity across populations, not an asset-specific breach probability.</p>
    </details>
    <details class="faq">
      <summary>How does Target GitHub Repository affect the score?</summary>
      <p>The edge calculator inspects the public GitHub repository's file tree for CI workflows (<code>.github/workflows</code>), test suites, and gateway/WAF configs (<code>wrangler</code>, <code>nginx</code>, <code>envoy</code>) plus fork/star signals to compute <code>MT:1–5</code> and blast radius. For full Python/JS/Go/Rust AST inspection and private repos, run the local zero-dependency CLI (<code>delta-t assess --repo .</code>).</p>
    </details>
  </div>
</section>
`;

  const pageScript = `
const PRESETS = {
  nextjs: ['vercel/next.js', 'CVE-2025-29927', '', 'internet', 'prod'],
  xz: ['tukaani-project/xz', 'CVE-2024-3094', '', 'internet', 'hvasset'],
  requests: ['psf/requests', 'CVE-2023-32681', '', 'internet', 'prod'],
  flask: ['pallets/flask', 'CVE-2023-30861', '', 'internal', 'prod'],
  vrt: ['expressjs/express', '', 'P2', 'internet', 'hvasset']
};

function showToast(msg) {
  const el = document.getElementById('context-toast');
  if (!el) return;
  if (!msg) { el.classList.remove('show'); return; }
  el.textContent = msg;
  el.classList.add('show');
}

function updateCliSnippet() {
  const repo = document.getElementById('f-repo').value.trim() || '.';
  const cve = document.getElementById('f-cve').value.trim();
  const vrt = document.getElementById('f-vrt').value;
  const cwe = document.getElementById('f-cwe').value.trim();
  const cvss = document.getElementById('f-cvss').value.trim();
  const exp = document.getElementById('f-exp').value;
  const tier = document.getElementById('f-tier').value;
  const data = document.getElementById('f-data').value;
  const role = document.getElementById('f-role').value;
  const safety = document.getElementById('f-safety').value;
  const ssvcExp = document.getElementById('f-ssvc-exp').value;
  const missionImpact = document.getElementById('f-mission-impact').value;
  const waf = document.getElementById('f-waf').checked;
  const poc = document.getElementById('f-poc').checked;
  const kev = document.getElementById('f-kev').checked;
  const parts = ['delta-t assess', '--repo ' + repo];
  if (cve) parts.push('--cve ' + cve);
  if (vrt) parts.push('--vrt ' + vrt);
  if (cwe) parts.push('--cwe ' + cwe);
  if (cvss) parts.push('--cvss "' + cvss + '"');
  parts.push('--exposure ' + exp, '--mission-tier ' + tier);
  if (data && data !== 'standard') parts.push('--data ' + data);
  if (role && role !== 'coordinator') parts.push('--ssvc-role ' + role);
  if (safety && safety !== 'auto') parts.push('--safety-impact ' + safety);
  if (ssvcExp && ssvcExp !== 'auto') parts.push('--ssvc-exposure ' + ssvcExp);
  if (missionImpact && missionImpact !== 'auto') parts.push('--mission-impact ' + missionImpact);
  if (waf) parts.push('--waf');
  if (poc) parts.push('--poc');
  if (kev) parts.push('--kev');
  parts.push('--intel-mirror ' + ${JSON.stringify(cleanOrigin)});
  document.getElementById('cli-mirror-cmd').textContent = parts.join(' ');
}

function setPreset(repo, cve, vrt, exp, tier, toastMsg) {
  document.getElementById('f-repo').value = repo;
  document.getElementById('f-cve').value = cve;
  document.getElementById('f-vrt').value = vrt;
  document.getElementById('f-cwe').value = '';
  document.getElementById('f-cvss').value = '';
  document.getElementById('f-exp').value = exp;
  document.getElementById('f-tier').value = tier;
  document.getElementById('f-data').value = 'standard';
  document.getElementById('f-mission-impact').value = 'auto';
  document.getElementById('f-waf').checked = false;
  document.getElementById('f-poc').checked = false;
  document.getElementById('f-kev').checked = false;
  showToast(toastMsg || '');
  runAssess();
}

function buildShareQuery() {
  const qs = new URLSearchParams();
  const repo = document.getElementById('f-repo').value.trim();
  const cve = document.getElementById('f-cve').value.trim();
  const vrt = document.getElementById('f-vrt').value;
  const cwe = document.getElementById('f-cwe').value.trim();
  const cvss = document.getElementById('f-cvss').value.trim();
  const exp = document.getElementById('f-exp').value;
  const tier = document.getElementById('f-tier').value;
  const data = document.getElementById('f-data').value;
  const role = document.getElementById('f-role').value;
  const safety = document.getElementById('f-safety').value;
  const ssvcExp = document.getElementById('f-ssvc-exp').value;
  const missionImpact = document.getElementById('f-mission-impact').value;
  const waf = document.getElementById('f-waf').checked;
  const poc = document.getElementById('f-poc').checked;
  const kev = document.getElementById('f-kev').checked;
  if (repo) qs.set('repo', repo);
  if (cve) qs.set('cve', cve);
  if (vrt) qs.set('vrt', vrt);
  if (cwe) qs.set('cwe', cwe);
  if (cvss) qs.set('cvss', cvss);
  if (exp) qs.set('exposure', exp);
  if (tier) qs.set('mission', tier);
  if (data && data !== 'standard') qs.set('data', data);
  if (role && role !== 'coordinator') qs.set('ssvc_role', role);
  if (safety && safety !== 'auto') qs.set('safety_impact', safety);
  if (ssvcExp && ssvcExp !== 'auto') qs.set('ssvc_exposure', ssvcExp);
  if (missionImpact && missionImpact !== 'auto') qs.set('mission_impact', missionImpact);
  if (waf) qs.set('waf', 'true');
  if (poc) qs.set('poc', 'true');
  if (kev) qs.set('kev', 'true');
  return qs;
}

function logWidth(min) {
  const m = Math.max(5, Number(min) || 15);
  const pct = (Math.log10(m) / Math.log10(43200)) * 100;
  return Math.max(8, Math.min(100, Math.round(pct)));
}

async function runAssess() {
  const repo = document.getElementById('f-repo').value.trim();
  const cve = document.getElementById('f-cve').value.trim();
  const vrt = document.getElementById('f-vrt').value;
  const cwe = document.getElementById('f-cwe').value.trim();
  const cvss = document.getElementById('f-cvss').value.trim();
  const exposure = document.getElementById('f-exp').value;
  const mission_tier = document.getElementById('f-tier').value;
  const data = document.getElementById('f-data').value;
  const ssvc_role = document.getElementById('f-role').value;
  const safety_impact = document.getElementById('f-safety').value;
  const ssvc_exposure = document.getElementById('f-ssvc-exp').value;
  const mission_impact = document.getElementById('f-mission-impact').value;
  const waf = document.getElementById('f-waf').checked;
  const poc = document.getElementById('f-poc').checked;
  const kev = document.getElementById('f-kev').checked;
  updateCliSnippet();
  const el = document.getElementById('res-body');
  el.textContent = 'Evaluating Δt = τ_A − τ_D on Cloudflare Edge…';
  const qs = new URLSearchParams({ repo, exposure, mission_tier, data, ssvc_role });
  if (safety_impact && safety_impact !== 'auto') qs.set('safety_impact', safety_impact);
  if (ssvc_exposure && ssvc_exposure !== 'auto') qs.set('ssvc_exposure', ssvc_exposure);
  if (mission_impact && mission_impact !== 'auto') qs.set('mission_impact', mission_impact);
  if (cve) qs.set('cve', cve);
  if (vrt) qs.set('vrt', vrt);
  if (cwe) qs.set('cwe', cwe);
  if (cvss) qs.set('cvss', cvss);
  if (waf) qs.set('waf', 'true');
  if (poc) qs.set('poc', 'true');
  if (kev) qs.set('kev', 'true');
  const r = await fetch('/api/v1/assess?' + qs.toString());
  const d = await r.json();
  if (!r.ok) { el.textContent = 'Error: ' + (d.error || r.status); return; }
  const dt = d.delta_t, cv = d.carver_v, ax = cv.axes || {};
  const ssvcDecision = cv.ssvc_decision || cv.gov_cisa_ssvc_decision || 'TRACK';
  const ssvcLabel = d.ssvc_role === 'deployer' ? 'CERT/CC Deployer SSVC' : 'CISA SSVC (coordinator)';
  document.getElementById('score-target-badge').textContent = d.target_repo + (cve ? ' · ' + cve : (vrt ? ' · VRT ' + vrt : ''));
  const surv = dt.survival
    ? \`\${(dt.survival.p_exploitation_activity_14d_unmitigated*100).toFixed(1)}% → \${(dt.survival.p_exploitation_activity_14d_guarded*100).toFixed(1)}% (-\${(dt.survival.modeled_14d_exposure_reduction*100).toFixed(1)}% modeled exposure)\`
    : 'N/A (no EPSS score)';
  const safeRepoParts = String(d.target_repo || '').split('/').filter(Boolean).map(encodeURIComponent).join('/');
  const safeCveSeg = encodeURIComponent(cve);
  const badgeUrl = (cve && safeRepoParts.includes('/')) ? \`\${location.origin}/badge/\${safeRepoParts}/\${safeCveSeg}.svg\` : '';
  const safeBadgeUrl = escHtml(badgeUrl);
  const badgeMd = badgeUrl ? \`![Δt](\${badgeUrl})\` : '';
  const wA = logWidth(dt.tau_a_minutes);
  const wD = logWidth(dt.tau_d_minutes);
  const advMeta = d.advisory ? [
    d.advisory.in_kev ? '<span class="badge-mini badge-kev">CISA KEV ACTIVE</span>' : '',
    d.advisory.kev_ransomware === 'Known' ? '<span class="badge-mini badge-kev">RANSOMWARE</span>' : '',
    d.advisory.epss !== null && d.advisory.epss !== undefined ? \`<span class="badge-mini">EPSS \${(Number(d.advisory.epss)*100).toFixed(2)}%</span>\` : '',
    \`<span class="badge-mini">CVSS \${escHtml(d.cvss.version)} · \${Number(d.cvss.base_score).toFixed(1)}</span>\`
  ].filter(Boolean).join(' ') : \`<span class="badge-mini">CVSS \${escHtml(d.cvss.version)} · \${Number(d.cvss.base_score).toFixed(1)}</span>\`;

  el.innerHTML = \`
    <div style="margin-bottom:12px;display:flex;flex-wrap:wrap;gap:4px;align-items:center;">\${advMeta}</div>
    <div class="kpis">
      <div class="kpi"><div class="kpi-lbl">Clock Margin (Δt)</div><div class="kpi-val \${escHtml(dt.status)}">\${escHtml(dt.delta_t_human)}</div><div class="kpi-sub">Band \${escHtml(dt.tempo_band_human)}</div></div>
      <div class="kpi"><div class="kpi-lbl">OODA Ratio (ρ)</div><div class="kpi-val \${escHtml(dt.status)}">\${Number(dt.rho).toFixed(2)}x \${escHtml(dt.status)}</div><div class="kpi-sub">τ_A=\${escHtml(dt.tau_a_human)} vs τ_D=\${escHtml(dt.tau_d_human)}</div></div>
      <div class="kpi"><div class="kpi-lbl">\${escHtml(ssvcLabel)}</div><div class="kpi-val \${escHtml(ssvcDecision)}">\${escHtml(ssvcDecision)}\${cv.pre_exploit_tempo_deficit ? ' ⚠️' : ''}</div><div class="kpi-sub">CARVER-V \${Number(cv.raw_total)}/30</div></div>
      <div class="kpi"><div class="kpi-lbl">Mitigation Tempo</div><div class="kpi-val" style="color:var(--cyan);">MT:\${Number(d.mitigation_tempo.score)}/5</div><div class="kpi-sub">80% guardrail: \${escHtml(dt.tau_d_human)}</div></div>
    </div>

    <div class="clock-panel">
      <div style="font-family:var(--mono);font-size:11px;color:var(--muted);text-transform:uppercase;margin-bottom:4px;">Two-Clock Comparison (Log Scale: 15m → 30d)</div>
      <div class="clock-line">
        <span class="clock-lbl" style="color:#fca5a5;">Attacker τ_A</span>
        <div class="clock-bar-wrap"><div class="clock-bar-a" style="width:\${wA}%;"></div></div>
        <span class="clock-dur" style="color:#fca5a5;">\${escHtml(dt.tau_a_human)}</span>
      </div>
      <div class="clock-line">
        <span class="clock-lbl" style="color:#7dd3fc;">Defender τ_D</span>
        <div class="clock-bar-wrap"><div class="clock-bar-d" style="width:\${wD}%;"></div></div>
        <span class="clock-dur" style="color:#7dd3fc;">\${escHtml(dt.tau_d_human)}</span>
      </div>
    </div>

    <div class="axes-strip" aria-label="CARVER-V 7-axis breakdown">
      <div class="axis-pill"><div class="ak">C · Crit</div><div class="av">\${Number(ax.C || 0)}/5</div></div>
      <div class="axis-pill"><div class="ak">A · Acc</div><div class="av">\${Number(ax.A || 0)}/5</div></div>
      <div class="axis-pill"><div class="ak">R · Rec</div><div class="av">\${Number(ax.R || 0)}/5</div></div>
      <div class="axis-pill"><div class="ak">V · Vuln</div><div class="av">\${Number(ax.V || 0)}/5</div></div>
      <div class="axis-pill"><div class="ak">E · Eff</div><div class="av">\${Number(ax.E || 0)}/5</div></div>
      <div class="axis-pill"><div class="ak">Rz · Rec</div><div class="av">\${Number(ax.Rz || 0)}/5</div></div>
      <div class="axis-pill" style="border-color:rgba(56,189,248,0.4);"><div class="ak" style="color:var(--cyan);">MT</div><div class="av" style="color:var(--cyan);">\${Number(ax.MT || 0)}/5</div></div>
    </div>

    <div class="action-callout">
      <div style="font-family:var(--mono);font-size:11px;text-transform:uppercase;color:var(--cyan);font-weight:700;margin-bottom:4px;">80% Containment Guardrail Action Now</div>
      <div style="color:var(--text);font-weight:600;">\${escHtml(d.cwe.id)} — \${escHtml(d.mitigation_tempo.action)}</div>
      <div style="font-family:var(--mono);font-size:11.5px;color:var(--text-2);margin-top:6px;">14-Day Activity Prior (η=80%): <strong>\${escHtml(surv)}</strong></div>
    </div>

    <div class="vec-box">
      <div class="vec-row">
        <div class="vec-val"><strong>CARVER-V:</strong> \${escHtml(cv.vector)}</div>
        <button class="copy-btn" type="button" data-copy="\${escHtml(cv.vector)}">Copy</button>
      </div>
      <div class="vec-row">
        <div class="vec-val"><strong>MT Overlay:</strong> \${escHtml(d.mt_overlay)}</div>
        <button class="copy-btn" type="button" data-copy="\${escHtml(d.mt_overlay)}">Copy</button>
      </div>
      \${badgeUrl ? \`
      <div class="vec-row" style="padding-top:6px;border-top:1px solid #1b2842;">
        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
          <img src="\${safeBadgeUrl}" alt="Delta t SVG status badge">
          <span style="color:var(--muted);font-size:11px;">Live README / PR Badge</span>
        </div>
        <button class="copy-btn" type="button" data-copy="\${escHtml(badgeMd)}">Copy Markdown</button>
      </div>\` : ''}
    </div>
  \`;
}

document.querySelectorAll('[data-preset]').forEach(btn => {
  btn.addEventListener('click', () => {
    const p = PRESETS[btn.getAttribute('data-preset')];
    if (p) setPreset(p[0], p[1], p[2], p[3], p[4], '');
  });
});

document.getElementById('run-assess-btn').addEventListener('click', () => { showToast(''); runAssess(); });
document.getElementById('copy-link-btn').addEventListener('click', (ev) => {
  const qs = buildShareQuery();
  const nextPath = '/triage' + (qs.toString() ? ('?' + qs.toString()) : '');
  if (window.history && window.history.replaceState) {
    window.history.replaceState(null, '', nextPath);
  }
  copyText(location.origin + nextPath, ev.currentTarget);
});

async function loadKevs() {
  try {
    const k = await fetch('/api/v1/kev/recent').then(r => r.json());
    if (k.items?.length) {
      document.querySelector('#kev-tbl tbody').innerHTML = k.items.map(x => \`
        <tr>
          <td class="nowrap"><strong>\${escHtml(x.cve_id)}</strong></td>
          <td>\${escHtml(x.vendor)} · \${escHtml(x.product)}</td>
          <td class="nowrap">\${escHtml(x.date_added)}</td>
          <td class="nowrap \${x.ransomware_use === 'Known' ? 'ACT' : ''}">\${escHtml(x.ransomware_use)}</td>
          <td class="nowrap">\${x.epss !== null && x.epss !== undefined ? escHtml((Number(x.epss)*100).toFixed(1)+'%') : '—'}</td>
          <td class="nowrap"><button class="btn-sm kev-score-btn" type="button" data-cve="\${escHtml(x.cve_id)}" aria-label="Test \${escHtml(x.cve_id)} against target repo">Test vs. Repo</button></td>
        </tr>\`).join('');
    }
  } catch (_) {}
}

document.addEventListener('click', (ev) => {
  const btn = ev.target && ev.target.closest ? ev.target.closest('.kev-score-btn') : null;
  if (btn && btn.dataset.cve) {
    const curRepo = document.getElementById('f-repo').value.trim() || 'vercel/next.js';
    const curExp = document.getElementById('f-exp').value;
    const curTier = document.getElementById('f-tier').value;
    setPreset(
      curRepo,
      btn.dataset.cve,
      '',
      curExp,
      curTier,
      'Loaded ' + btn.dataset.cve + ' against your selected target repo (' + curRepo + '). Change Target GitHub Repository to test your own service.'
    );
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }
});

// Hydrate inputs from URL query string if linked from /ledger, /cve/:id, or shared link
(function hydrateFromQuery() {
  const sp = new URLSearchParams(location.search);
  const truthy = v => ['1', 'true', 'yes'].includes(String(v || '').toLowerCase());
  let loadedFromLink = false;
  if (sp.has('repo')) { document.getElementById('f-repo').value = sp.get('repo') || 'vercel/next.js'; }
  if (sp.has('cve')) { document.getElementById('f-cve').value = sp.get('cve') || ''; loadedFromLink = true; }
  else if (sp.has('cvss') || sp.has('cwe') || sp.has('vrt')) { document.getElementById('f-cve').value = ''; }
  if (sp.has('vrt')) { document.getElementById('f-vrt').value = sp.get('vrt') || ''; loadedFromLink = true; }
  if (sp.has('cwe')) { document.getElementById('f-cwe').value = sp.get('cwe') || ''; loadedFromLink = true; }
  if (sp.has('cvss')) { document.getElementById('f-cvss').value = sp.get('cvss') || ''; loadedFromLink = true; }
  if (sp.has('exposure')) { document.getElementById('f-exp').value = sp.get('exposure') || 'internet'; }
  const mVal = sp.get('mission') || sp.get('mission_tier');
  if (mVal) { document.getElementById('f-tier').value = mVal; }
  if (sp.has('data')) { document.getElementById('f-data').value = sp.get('data') || 'standard'; }
  if (sp.has('ssvc_role')) { document.getElementById('f-role').value = sp.get('ssvc_role') || 'coordinator'; }
  if (sp.has('safety_impact')) { document.getElementById('f-safety').value = sp.get('safety_impact') || 'auto'; }
  if (sp.has('ssvc_exposure')) { document.getElementById('f-ssvc-exp').value = sp.get('ssvc_exposure') || 'auto'; }
  if (sp.has('mission_impact')) { document.getElementById('f-mission-impact').value = sp.get('mission_impact') || 'auto'; }
  if (sp.has('waf')) { document.getElementById('f-waf').checked = truthy(sp.get('waf')); }
  if (sp.has('poc')) { document.getElementById('f-poc').checked = truthy(sp.get('poc')); }
  if (sp.has('kev')) { document.getElementById('f-kev').checked = truthy(sp.get('kev')); }
  if (loadedFromLink && sp.get('cve')) {
    const curRepo = document.getElementById('f-repo').value.trim();
    showToast('Loaded ' + sp.get('cve') + ' from the Historical Ledger — scoring against target repo ' + curRepo + '. Update the repository field to test your own stack.');
  }
})();

loadKevs();
runAssess();
`;

  return renderPage({
    activeNav: "triage",
    title: "Live Edge Triage Calculator — Δt (delta-t)",
    description:
      "Score any CVE, GHSA, or Bugcrowd VRT against your GitHub repository on Cloudflare Edge. Instant Δt clock margin, CARVER-V, Mitigation Tempo (/MT), and CISA SSVC.",
    canonicalPath: "/triage",
    origin,
    extraCss: TRIAGE_CSS,
    bodyHtml,
    pageScript,
  });
}
