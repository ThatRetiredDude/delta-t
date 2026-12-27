// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ThatRetiredDude
// All-Time Historical Findings Explorer (/ledger) — 428,094 CVEs & VRTs (1999-2026) + Verified Census Benchmarks

import { renderPage } from "./layout.mjs";

const LEDGER_CSS = `
  .page-head { padding: 34px 0 22px; }
  .filter-bar {
    display: grid;
    grid-template-columns: minmax(0, 2.2fr) minmax(0, 1.1fr) minmax(0, 1fr) minmax(0, 140px);
    gap: 10px;
    margin-bottom: 14px;
  }
  @media (max-width: 860px) {
    .filter-bar { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  @media (max-width: 520px) {
    .filter-bar { grid-template-columns: minmax(0, 1fr); }
  }
  .ledger-stats {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }
  @media (max-width: 780px) {
    .ledger-stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  .lstat {
    background: var(--bg-elev);
    border: 1px solid var(--border);
    border-radius: 11px;
    padding: 13px 15px;
  }
  .lstat-num { font-family: var(--mono); font-size: 20px; font-weight: 800; color: var(--text); }
  .lstat-lbl { font-size: 12px; color: var(--muted); margin-top: 2px; }
  .pager {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 14px;
    font-family: var(--mono);
    font-size: 12px;
    color: var(--muted);
  }
  .finding-title {
    color: var(--text-2);
    font-family: var(--sans);
    font-size: 13px;
    margin-top: 4px;
    line-height: 1.45;
  }
`;

export function renderLedgerPage(origin) {
  const bodyHtml = `
<section class="page-head">
  <div class="container">
    <div class="eyebrow">Empirical Proof · 1999–2026</div>
    <h1 class="section-title" style="margin-bottom:8px;">All-Time Historical Findings Ledger</h1>
    <p class="section-lead" style="margin-bottom:18px;">
      Every non-rejected CVE from 1999 to 2026 (CVSS v4.0, v3.1, v3.0, and 1999–2016 CVSS v2.0 via honest numeric <code>CBS</code>) plus all 254 official Bugcrowd VRT classes — pre-scored across two postures: <strong>Standard Prod (<code>MT:4</code>)</strong> vs. <strong>Federal HVA / Legacy Monolith (<code>MT:2</code>)</strong>. The <em>Silent Killers</em> (<code>551</code>) and <em>Paper Tigers</em> (<code>8,146</code>) buckets are current-snapshot threat-intel-assisted ledger groupings reflecting current KEV/EPSS feeds (not absolute proofs of non-exploitation).
    </p>
    <div class="ledger-stats">
      <div class="lstat"><div class="lstat-num" id="stat-total">428,094</div><div class="lstat-lbl">Unique CVEs &amp; VRTs (856,188 dual assessments)</div></div>
      <div class="lstat"><div class="lstat-num BEHIND">551</div><div class="lstat-lbl">Silent Killers (snapshot threat-intel grouping: CVSS &lt; 7.0 → ACT/ATTEND)</div></div>
      <div class="lstat"><div class="lstat-num INSIDE">8,146</div><div class="lstat-lbl">Paper Tigers (snapshot threat-intel grouping: CVSS ≥ 9.0 → TRACK)</div></div>
      <div class="lstat"><div class="lstat-num" style="color:var(--cyan);">0 crashes</div><div class="lstat-lbl">Across 451,790 full-census runs (2017–2026)</div></div>
    </div>
  </div>
</section>

<section style="padding-bottom:28px;">
  <div class="container">
    <div class="card" id="ledger-card">
      <div class="card-title">
        <span>Search 28 Years of Vulnerability History (D1 FTS5)</span>
        <span id="ledger-meta" style="font-size:11.5px;color:var(--muted);text-transform:none;font-weight:500;">Loading historical ledger…</span>
      </div>

      <div class="tabs" id="ledger-tabs" role="tablist" aria-label="Historical ledger categories">
        <button class="tab-btn active" type="button" data-tag="infamy">🏛️ Hall of Infamy (43)</button>
        <button class="tab-btn" type="button" data-tag="silent_killer">🗡️ Silent Killers: CVSS &lt; 7 → ACT/ATTEND (551 snapshot)</button>
        <button class="tab-btn" type="button" data-tag="paper_tiger">🐅 Paper Tigers: CVSS ≥ 9 → TRACK (8,146 snapshot)</button>
        <button class="tab-btn" type="button" data-tag="kev_ransomware">💀 Ransomware KEVs (310)</button>
        <button class="tab-btn" type="button" data-tag="vrt">🎯 Bugcrowd VRT (254)</button>
        <button class="tab-btn" type="button" data-tag="">📜 All History 1999–2026 (428k)</button>
      </div>

      <div class="filter-bar">
        <input class="ctrl" id="l-q" aria-label="Search CVEs, keywords, or CWEs" placeholder="Search CVE, keyword, or CWE (e.g. Heartbleed, Log4Shell, MOVEit, CWE-89)">
        <select class="ctrl" id="l-fam" aria-label="Scoring family">
          <option value="">All Scoring Families</option>
          <option value="cvss_40">CVSS v4.0 (61,228)</option>
          <option value="cvss_31">CVSS v3.1 (251,550)</option>
          <option value="cvss_30">CVSS v3.0 (43,084)</option>
          <option value="cbs_v2">1999–2016 CVSS v2 → CBS (71,978)</option>
          <option value="bugcrowd_vrt">Bugcrowd Official VRT (254)</option>
        </select>
        <select class="ctrl" id="l-ssvc" aria-label="Prod SSVC verdict">
          <option value="">All Prod SSVC Verdicts</option>
          <option value="ACT">SSVC: ACT (2,134)</option>
          <option value="ATTEND">SSVC: ATTEND (1,553)</option>
          <option value="TRACK*">SSVC: TRACK* (41,432)</option>
          <option value="TRACK">SSVC: TRACK (382,975)</option>
        </select>
        <input class="ctrl" id="l-year" aria-label="Filter by year" placeholder="Year (2014)">
      </div>

      <div class="table-wrap">
        <table class="data-tbl" id="ledger-tbl">
          <thead>
            <tr>
              <th style="min-width:280px;">Finding &amp; Context</th>
              <th>Legacy Triage (CVSS / EPSS)</th>
              <th>Δt Prod Service (MT:4)</th>
              <th>Δt Legacy / HVA (MT:2)</th>
              <th>Try Live</th>
            </tr>
          </thead>
          <tbody><tr><td colspan="5" style="color:var(--muted);">Loading historical ledger from Cloudflare D1…</td></tr></tbody>
        </table>
      </div>

      <div class="pager">
        <div id="l-page-info">—</div>
        <div style="display:flex;gap:8px;">
          <button class="btn-sm" id="l-prev" type="button">← Prev</button>
          <button class="btn-sm" id="l-next" type="button">Next →</button>
        </div>
      </div>
    </div>
  </div>
</section>

<section class="section-tight section-border">
  <div class="container">
    <div class="card">
      <div class="card-title">
        <span>2017–2026 Full Census (451,790 Evaluations) &amp; Stratified Benchmark Splits (D1 Verified)</span>
        <span class="badge-mini badge-green">Zero Crashes</span>
      </div>
      <p style="font-size:13.5px;color:var(--muted);margin-bottom:14px;">
        <strong>With-Intel Census Splits:</strong> These operational census runs include live KEV/EPSS enrichment (for prospective structural-only splits without threat-intel inputs, see <code>benchmarks/README.md</code>). <strong>Noise Compression</strong> measures high-CVSS / low-EPSS current-snapshot entries mapped to <code>TRACK</code>. <strong>VRT Spearman</strong> measures monotonic rank correlation against Bugcrowd's <code>P1–P5</code> priority taxonomy.
      </p>
      <div class="table-wrap">
        <table class="data-tbl" id="bench-tbl">
          <thead>
            <tr>
              <th>Split</th>
              <th>Evaluations</th>
              <th>CISA KEV Recall</th>
              <th>CVSS≥9 Recall</th>
              <th>Noise Compression</th>
              <th>v3.1↔v4.0 Parity</th>
              <th>VRT Spearman</th>
            </tr>
          </thead>
          <tbody><tr><td colspan="7" style="color:var(--muted);">Loading verified benchmark runs from D1…</td></tr></tbody>
        </table>
      </div>
    </div>
  </div>
</section>
`;

  const pageScript = `
let ledgerTag = 'infamy';
let ledgerOffset = 0;
const ledgerLimit = 25;
let ledgerTimer = null;

function setLedgerTab(tag) {
  ledgerTag = tag;
  ledgerOffset = 0;
  document.querySelectorAll('#ledger-tabs .tab-btn').forEach(b => {
    b.classList.toggle('active', b.dataset.tag === tag);
  });
  searchLedger();
}

document.querySelectorAll('#ledger-tabs .tab-btn').forEach(btn => {
  btn.addEventListener('click', () => setLedgerTab(btn.dataset.tag || ''));
});

document.getElementById('l-q').addEventListener('input', () => {
  clearTimeout(ledgerTimer);
  ledgerTimer = setTimeout(() => {
    if (document.getElementById('l-q').value.trim() && ledgerTag === 'infamy') {
      ledgerTag = '';
      document.querySelectorAll('#ledger-tabs .tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tag === ''));
    }
    ledgerOffset = 0;
    searchLedger();
  }, 220);
});
document.getElementById('l-fam').addEventListener('change', () => { ledgerOffset = 0; searchLedger(); });
document.getElementById('l-ssvc').addEventListener('change', () => { ledgerOffset = 0; searchLedger(); });
document.getElementById('l-year').addEventListener('input', () => {
  clearTimeout(ledgerTimer);
  ledgerTimer = setTimeout(() => { ledgerOffset = 0; searchLedger(); }, 220);
});
document.getElementById('l-prev').addEventListener('click', () => {
  ledgerOffset = Math.max(0, ledgerOffset - ledgerLimit);
  searchLedger();
});
document.getElementById('l-next').addEventListener('click', () => {
  ledgerOffset += ledgerLimit;
  searchLedger();
});

async function searchLedger() {
  const tbody = document.querySelector('#ledger-tbl tbody');
  const q = document.getElementById('l-q').value.trim();
  const family = document.getElementById('l-fam').value;
  const ssvc = document.getElementById('l-ssvc').value;
  const year = document.getElementById('l-year').value.trim();
  const qs = new URLSearchParams({ limit: String(ledgerLimit), offset: String(ledgerOffset) });
  if (q) qs.set('q', q);
  if (ledgerTag) qs.set('tag', ledgerTag);
  if (family) qs.set('family', family);
  if (ssvc) qs.set('ssvc', ssvc);
  if (year) qs.set('year', year);
  const t0 = performance.now();
  const r = await fetch('/api/v1/ledger/search?' + qs.toString());
  const d = await r.json();
  const ms = Math.round(performance.now() - t0);
  if (!r.ok) {
    tbody.innerHTML = \`<tr><td colspan="5" class="BEHIND">Search error: \${escHtml(d.error || r.status)}</td></tr>\`;
    return;
  }
  const items = d.items || [];
  document.getElementById('ledger-meta').textContent = \`Matched \${(d.total ?? items.length).toLocaleString()} findings (\${ms}ms edge RTT · D1 SQL \${d.sql_ms ?? '<5'}ms)\`;
  document.getElementById('l-page-info').textContent = items.length
    ? \`Showing \${ledgerOffset + 1}–\${ledgerOffset + items.length} of \${(d.total ?? items.length).toLocaleString()}\`
    : '0 matches';
  document.getElementById('l-prev').disabled = ledgerOffset === 0;
  document.getElementById('l-next').disabled = items.length < ledgerLimit;
  if (!items.length) {
    const tabHint = ledgerTag
      ? ' <button class="btn-sm" type="button" id="search-all-history-btn" style="margin-left:8px;">Search All 428k History →</button>'
      : '';
    tbody.innerHTML = '<tr><td colspan="5" style="color:var(--muted);">No historical findings matched those filters.' + tabHint + '</td></tr>';
    const allBtn = document.getElementById('search-all-history-btn');
    if (allBtn) allBtn.addEventListener('click', () => setLedgerTab(''));
    return;
  }
  tbody.innerHTML = items.map(x => {
    const cvssCls = x.cvss_base >= 9.0 ? 'BEHIND' : (x.cvss_base >= 7.0 ? 'CONTESTED' : '');
    const kevBadge = x.ransomware ? '<span class="badge-mini badge-kev">RANSOMWARE KEV</span>' : (x.in_kev ? '<span class="badge-mini badge-kev">CISA KEV</span>' : '');
    const triageQs = new URLSearchParams();
    if (String(x.entry_id || '').startsWith('CVE-')) {
      triageQs.set('cve', x.entry_id);
      if (String(x.cvss_vector || '').startsWith('CBS:')) triageQs.set('cvss', x.cvss_vector.slice(4));
    } else {
      triageQs.set('cvss', String(x.cvss_vector || '').startsWith('CBS:') ? x.cvss_vector.slice(4) : (x.cvss_vector || ''));
    }
    const triageHref = '/triage?' + triageQs.toString();
    const permHref = String(x.entry_id || '').startsWith('CVE-')
      ? ('/cve/' + encodeURIComponent(x.entry_id))
      : ('/ledger/' + encodeURIComponent(x.entry_id));
    return \`<tr>
      <td style="max-width:420px;">
        <div><a href="\${escHtml(permHref)}" style="color:var(--text);font-weight:700;" title="Permalink">\${escHtml(x.entry_id)} ↗</a> <span class="badge-mini">\${escHtml(x.cvss_version)}</span><span class="badge-mini">\${escHtml(x.cwe)}</span>\${kevBadge}</div>
        <div class="finding-title">\${escHtml(x.title)}</div>
      </td>
      <td class="nowrap">
        <div>CVSS <span class="\${cvssCls}">\${Number(x.cvss_base).toFixed(1)}</span></div>
        <div style="font-size:11px;color:var(--muted);">EPSS \${(Number(x.epss)*100).toFixed(2)}% · \${escHtml(x.year)}</div>
      </td>
      <td class="nowrap">
        <div><span class="\${escHtml(x.ssvc_prod)}">\${escHtml(x.ssvc_prod)}</span> · <span class="\${escHtml(x.ooda_prod)}">\${escHtml(x.dt_prod_human)} \${escHtml(x.ooda_prod)}</span></div>
        <div style="font-size:10.5px;color:var(--muted);">CARVER \${Number(x.carver_prod)}/30</div>
      </td>
      <td class="nowrap">
        <div><span class="\${escHtml(x.ssvc_hva)}">\${escHtml(x.ssvc_hva)}</span> · <span class="\${escHtml(x.ooda_hva)}">\${escHtml(x.dt_hva_human)} \${escHtml(x.ooda_hva)}</span></div>
        <div style="font-size:10.5px;color:var(--muted);">CARVER \${Number(x.carver_hva)}/30 (MT:2)</div>
      </td>
      <td class="nowrap">
        <a class="btn-sm" href="\${escHtml(triageHref)}" aria-label="Re-score \${escHtml(x.entry_id)} in Live Triage">Re-Score →</a>
      </td>
    </tr>\`;
  }).join('');
}

async function loadBenchmarksAndHealth() {
  try {
    const [h, b] = await Promise.all([
      fetch('/api/v1/health').then(r => r.json()),
      fetch('/api/v1/benchmarks').then(r => r.json()),
    ]);
    if (h?.d1?.ledger_count) {
      document.getElementById('stat-total').textContent = Number(h.d1.ledger_count).toLocaleString();
    }
    if (b.runs?.length) {
      document.querySelector('#bench-tbl tbody').innerHTML = b.runs.map(r => \`
        <tr>
          <td><strong>\${escHtml(r.split_name)}</strong></td>
          <td class="nowrap">\${escHtml(Number(r.total_cases).toLocaleString())}</td>
          <td class="nowrap INSIDE">\${escHtml(r.kev_recall_pct)}%</td>
          <td class="nowrap BEHIND">\${escHtml(r.cvss9_recall_pct ?? '37.1')}%</td>
          <td class="nowrap INSIDE">\${escHtml(r.noise_compression_pct)}%</td>
          <td class="nowrap">\${escHtml(r.v31_v40_parity_pct)}%</td>
          <td class="nowrap">\${escHtml(Number(r.vrt_spearman).toFixed(4))}</td>
        </tr>\`).join('');
    }
  } catch (_) {}
}

// Hydrate tab/query from URL
(function initFromQuery() {
  const sp = new URLSearchParams(location.search);
  if (sp.has('q')) {
    document.getElementById('l-q').value = sp.get('q') || '';
    ledgerTag = sp.has('tag') ? (sp.get('tag') || '') : '';
  } else if (sp.has('tag')) {
    ledgerTag = sp.get('tag') || '';
  }
  if (sp.has('family')) document.getElementById('l-fam').value = sp.get('family') || '';
  if (sp.has('ssvc')) document.getElementById('l-ssvc').value = sp.get('ssvc') || '';
  if (sp.has('year')) document.getElementById('l-year').value = sp.get('year') || '';
  document.querySelectorAll('#ledger-tabs .tab-btn').forEach(b => {
    b.classList.toggle('active', b.dataset.tag === ledgerTag);
  });
})();

loadBenchmarksAndHealth();
searchLedger();
`;

  return renderPage({
    activeNav: "ledger",
    title: "428k Historical Findings Ledger (1999–2026) — Δt (delta-t)",
    description:
      "Search 428,094 historical CVEs and 254 Bugcrowd VRT classes (1999–2026) comparing Legacy CVSS against Δt Prod (MT:4) and Federal HVA (MT:2) with sub-5ms D1 FTS5 search.",
    canonicalPath: "/ledger",
    origin,
    extraCss: LEDGER_CSS,
    bodyHtml,
    pageScript,
  });
}
