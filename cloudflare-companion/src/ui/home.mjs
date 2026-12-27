// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ThatRetiredDude
// Landing page (/) — What Delta t is, Why it exists, Interactive Clock Race, How It Works, and 60s Quickstart

import { escXml, normalizeSafeOrigin, renderPage } from "./layout.mjs";

const HOME_CSS = `
  .hero-section {
    padding: 58px 0 46px;
    position: relative;
  }
  .hero-grid {
    display: grid;
    grid-template-columns: minmax(0, 1.15fr) minmax(0, 0.95fr);
    gap: 32px;
    align-items: center;
  }
  @media (max-width: 960px) {
    .hero-grid { grid-template-columns: minmax(0, 1fr); gap: 26px; }
    .hero-section { padding: 36px 0 32px; }
  }
  .hero-h1 {
    font-size: clamp(32px, 4.4vw, 48px);
    font-weight: 850;
    letter-spacing: -0.035em;
    line-height: 1.09;
    margin: 14px 0 16px;
    color: var(--text);
  }
  .hero-h1 .accent {
    background: linear-gradient(90deg, #38bdf8 0%, #34d399 100%);
    -webkit-background-clip: text;
    background-clip: text;
    color: transparent;
  }
  .hero-sub {
    font-size: 16.5px;
    color: var(--text-2);
    line-height: 1.62;
    margin-bottom: 14px;
    max-width: 600px;
  }
  .hero-quip {
    font-size: 14.5px;
    color: var(--muted);
    margin-bottom: 24px;
    max-width: 600px;
  }
  .hero-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-bottom: 18px;
  }
  .install-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    background: var(--bg-well);
    border: 1px solid var(--border-hi);
    border-radius: 10px;
    padding: 10px 12px;
    max-width: 590px;
  }
  .install-cmd {
    font-family: var(--mono);
    font-size: 12.5px;
    color: #bae6fd;
    overflow-x: auto;
    white-space: nowrap;
  }
  .install-cmd .prompt { color: var(--green); user-select: none; margin-right: 6px; }

  /* Interactive Two-Clock Race Card */
  .race-card {
    background: linear-gradient(180deg, #0f182c 0%, #0a101f 100%);
    border: 1px solid var(--border-hi);
    border-radius: 16px;
    padding: 20px 22px;
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.55);
  }
  .race-scenarios {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-bottom: 16px;
  }
  .race-bars {
    display: flex;
    flex-direction: column;
    gap: 14px;
    margin: 16px 0;
  }
  .clock-row {
    background: var(--bg-well);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 14px;
  }
  .clock-meta {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 8px;
    margin-bottom: 8px;
    font-family: var(--mono);
    font-size: 12px;
  }
  .track-bg {
    height: 10px;
    border-radius: 999px;
    background: #141e33;
    overflow: hidden;
    position: relative;
  }
  .track-fill {
    height: 100%;
    border-radius: 999px;
    transition: width 0.4s cubic-bezier(0.22, 1, 0.36, 1);
  }
  .fill-att { background: linear-gradient(90deg, #ef4444, #f97316); }
  .fill-def { background: linear-gradient(90deg, #0ea5e9, #34d399); }
  .race-verdict {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 10px;
    margin-top: 14px;
  }
  .mini-kpi {
    background: var(--bg-well);
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 9px 11px;
    font-family: var(--mono);
  }
  .mini-kpi-lbl { font-size: 10.5px; color: var(--muted); text-transform: uppercase; }
  .mini-kpi-val { font-size: 16px; font-weight: 800; margin-top: 2px; }
  .race-explain {
    margin-top: 12px;
    font-size: 13px;
    color: var(--text-2);
    line-height: 1.5;
    padding: 10px 12px;
    background: rgba(56, 189, 248, 0.06);
    border-left: 3px solid var(--cyan);
    border-radius: 0 8px 8px 0;
  }

  /* Trust Strip */
  .trust-strip {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 14px;
    margin-top: 34px;
  }
  @media (max-width: 820px) {
    .trust-strip { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  .stat-tile {
    background: var(--bg-elev);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px 18px;
  }
  .stat-num {
    font-family: var(--mono);
    font-size: 24px;
    font-weight: 800;
    letter-spacing: -0.02em;
    color: var(--text);
  }
  .stat-lbl { font-size: 12.5px; color: var(--muted); margin-top: 3px; }

  /* Comparison cards */
  .vs-card { position: relative; }
  .vs-list { list-style: none; display: flex; flex-direction: column; gap: 11px; margin-top: 14px; }
  .vs-list li {
    display: flex;
    gap: 10px;
    align-items: flex-start;
    font-size: 14.5px;
    color: var(--text-2);
  }
  .vs-icon { font-family: var(--mono); font-weight: 800; flex-shrink: 0; margin-top: 1px; }

  /* MT Ladder */
  .mt-ladder { display: flex; flex-direction: column; gap: 8px; margin-top: 12px; }
  .mt-row {
    display: grid;
    grid-template-columns: 64px 115px 1fr;
    gap: 12px;
    align-items: center;
    padding: 10px 12px;
    background: var(--bg-well);
    border: 1px solid var(--border);
    border-radius: 9px;
    font-size: 13px;
  }
  @media (max-width: 600px) {
    .mt-row { grid-template-columns: 54px 1fr; }
    .mt-row .mt-mech { grid-column: 1 / -1; color: var(--muted); }
  }
  .mt-tag {
    font-family: var(--mono);
    font-weight: 800;
    font-size: 12.5px;
    text-align: center;
    padding: 3px 6px;
    border-radius: 6px;
  }
  .mt5 { background: rgba(52, 211, 153, 0.16); color: var(--green); }
  .mt4 { background: rgba(56, 189, 248, 0.16); color: var(--cyan); }
  .mt3 { background: rgba(251, 191, 36, 0.15); color: var(--amber); }
  .mt2 { background: rgba(249, 115, 22, 0.16); color: #fb923c; }
  .mt1 { background: rgba(248, 113, 113, 0.16); color: var(--red); }

  /* CARVER axis cards */
  .axis-card {
    background: var(--bg-well);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }
  .axis-head {
    display: flex;
    align-items: center;
    gap: 9px;
    margin-bottom: 6px;
    font-weight: 700;
    font-size: 14.5px;
  }
  .axis-letter {
    font-family: var(--mono);
    font-weight: 800;
    font-size: 12.5px;
    width: 28px;
    height: 28px;
    border-radius: 7px;
    background: rgba(56, 189, 248, 0.14);
    border: 1px solid rgba(56, 189, 248, 0.35);
    color: var(--cyan);
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }
  .axis-desc { font-size: 13px; color: var(--muted); line-height: 1.5; }

  /* Fusion steps */
  .fusion-flow {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 14px;
    margin-top: 16px;
  }
  @media (max-width: 820px) { .fusion-flow { grid-template-columns: minmax(0, 1fr); } }
  .step-box {
    background: var(--bg-well);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px;
  }
  .step-num {
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 800;
    color: var(--violet);
    text-transform: uppercase;
    letter-spacing: 0.06em;
    margin-bottom: 6px;
  }

  /* Proof jump cards */
  .proof-card {
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 12px;
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px;
    color: var(--text);
    transition: border-color 0.15s ease, transform 0.15s ease;
  }
  .proof-card:hover {
    border-color: var(--cyan);
    transform: translateY(-2px);
    color: var(--text);
  }
  .cta-banner {
    background: linear-gradient(135deg, rgba(14, 165, 233, 0.14), rgba(52, 211, 153, 0.09));
    border: 1px solid var(--border-hi);
    border-radius: 16px;
    padding: 36px 28px;
    text-align: center;
  }
`;

export function renderHomePage(origin) {
  const cleanOrigin = normalizeSafeOrigin(origin);
  const safeOrigin = escXml(cleanOrigin);
  const bodyHtml = `
<section class="hero-section">
  <div class="container">
    <div class="hero-grid">
      <div>
        <div class="pill">v0.4.2 · Pure Python Stdlib · Apache-2.0</div>
        <h1 class="hero-h1">
          Can your 80% guardrail land <span class="accent">before</span> an attacker exploits the bug?
        </h1>
        <p class="hero-sub">
          <strong>Δt (delta-t)</strong> is an open-source vulnerability triage engine that replaces static severity queues with real-world <strong>clock margin</strong> (<code>Δt = τ_A − τ_D</code>) — combining automated <code>CARVER-V</code> repo scoring, drop-in Mitigation Tempo (<code>/MT:1–5</code>), CISA SSVC, and local exploit-chain fusion.
        </p>
        <p class="hero-quip strike-quip">
          Bridging the gap between two very different kinds of <s>assholes</s> <span class="quip-sub">people with conflicting personalities</span>: legacy compliance triage and warfighter tempo.
        </p>
        <div class="hero-actions">
          <a class="btn btn-primary" href="/triage">Try Live Triage →</a>
          <a class="btn btn-secondary" href="#quickstart">60s Quickstart</a>
          <a class="btn btn-secondary" href="/ledger">428k Ledger</a>
        </div>
        <div class="install-bar">
          <div class="install-cmd" id="hero-install"><span class="prompt">$</span>brew install ThatRetiredDude/tap/delta-t</div>
          <button class="copy-btn" type="button" data-copy="brew install ThatRetiredDude/tap/delta-t">Copy</button>
        </div>
      </div>

      <div class="race-card" aria-label="Interactive Two-Clock Race Explainer">
        <div class="card-title">
          <span>Two-Clock Race: Δt = τ_A − τ_D</span>
          <span class="badge-mini" id="race-tag">Interactive Demo</span>
        </div>
        <p style="font-size:13px;color:var(--muted);margin-bottom:12px;">
          Pick a real-world scenario to see how <strong>attacker velocity (<code>τ_A</code>)</strong> races against <strong>your 80% containment speed (<code>τ_D</code>)</strong>:
        </p>
        <div class="race-scenarios" role="tablist" aria-label="Demo scenarios">
          <button class="btn-sm active" type="button" data-race="inside">Next.js KEV + Edge WAF (MT:5)</button>
          <button class="btn-sm" type="button" data-race="behind">Same KEV on Legacy App (MT:2)</button>
          <button class="btn-sm" type="button" data-race="tiger">CVSS 9.8 Paper Tiger (0.04% EPSS)</button>
        </div>

        <div class="race-bars">
          <div class="clock-row">
            <div class="clock-meta">
              <span style="color:#fca5a5;">⚡ Attacker Clock (τ_A) — reach &amp; weaponize</span>
              <strong id="r-tau-a" style="color:#fca5a5;">30m</strong>
            </div>
            <div class="track-bg"><div class="track-fill fill-att" id="r-bar-a" style="width:18%;"></div></div>
          </div>
          <div class="clock-row">
            <div class="clock-meta">
              <span style="color:#7dd3fc;">🛡️ Defender Clock (τ_D) — 80% guardrail</span>
              <strong id="r-tau-d" style="color:#7dd3fc;">15m</strong>
            </div>
            <div class="track-bg"><div class="track-fill fill-def" id="r-bar-d" style="width:10%;"></div></div>
          </div>
        </div>

        <div class="race-verdict">
          <div class="mini-kpi">
            <div class="mini-kpi-lbl">Margin (Δt)</div>
            <div class="mini-kpi-val INSIDE" id="r-dt">+15m</div>
          </div>
          <div class="mini-kpi">
            <div class="mini-kpi-lbl">OODA Tempo</div>
            <div class="mini-kpi-val INSIDE" id="r-ooda">2.00x INSIDE</div>
          </div>
          <div class="mini-kpi">
            <div class="mini-kpi-lbl">CISA SSVC</div>
            <div class="mini-kpi-val ACT" id="r-ssvc">ACT</div>
          </div>
        </div>

        <div class="race-explain" id="r-explain">
          <strong>Why SSVC is ACT while Tempo is INSIDE:</strong> Active exploitation demands immediate action, and your verified WAF/middleware guardrail (<code>MT:5 · 15m</code>) can land <em>before</em> automated scanners hit (<code>30m</code>) — cutting modeled 14-day exploitation-activity exposure by <strong>55%</strong> (EPSS pop. prior) while engineering ships the full patch.
        </div>
      </div>
    </div>

    <div class="trust-strip" id="trust-strip">
      <div class="stat-tile">
        <div class="stat-num" id="stat-ledger">428,094</div>
        <div class="stat-lbl">Historical CVEs &amp; VRTs indexed (1999–2026)</div>
      </div>
      <div class="stat-tile">
        <div class="stat-num INSIDE">36 + 72</div>
        <div class="stat-lbl">Exact CERT/CC SSVC &amp; FIRST CVSS v4.0 parity</div>
      </div>
      <div class="stat-tile">
        <div class="stat-num" style="color:var(--cyan);">207 / 32</div>
        <div class="stat-lbl">CWE profiles &amp; built-in Bugcrowd VRT CLI presets</div>
      </div>
      <div class="stat-tile">
        <div class="stat-num" style="color:var(--amber);">0 deps</div>
        <div class="stat-lbl">Pure Python 3.10+ stdlib · Air-gap ready</div>
      </div>
    </div>
  </div>
</section>

<section class="section section-border" id="why">
  <div class="container">
    <div class="eyebrow">Why Δt Exists</div>
    <h2 class="section-title">Static severity scores miss the race that actually gets you breached.</h2>
    <p class="section-lead">
      CVSS tells you how scary a bug looks in a textbook — not whether attackers are actively weaponizing it in 15 minutes, or whether your repo can ship a WAF rule in 10 minutes versus a 2-week monolith rebuild.
    </p>

    <div class="grid-2">
      <div class="card-subtle vs-card">
        <div class="card-title"><span style="color:var(--red);">Legacy Compliance Triage (CVSS Alone)</span></div>
        <ul class="vs-list">
          <li><span class="vs-icon BEHIND">✕</span><span><strong>Blind to live exploitation &amp; target posture:</strong> Static base severity treats theoretical flaws identically to actively exploited vulnerabilities, missing lower-CVSS threats (<strong>551</strong> current-snapshot threat-intel-assisted <em>Silent Killer</em> ledger groupings with <code>CVSS &lt; 7.0</code>) when KEV/EPSS, reachability, and repo tempo are ignored.</span></li>
          <li><span class="vs-icon BEHIND">✕</span><span><strong>Drowns engineers in Paper Tigers:</strong> Pages on-call for <strong>8,146</strong> current-snapshot threat-intel-assisted <code>CVSS 9.0–10.0</code> ledger groupings (and test-only <code>devDependencies</code>) that lack active-exploitation signals in current KEV/EPSS feeds.</span></li>
          <li><span class="vs-icon BEHIND">✕</span><span><strong>Blind to your repo's speed:</strong> Treats a 15-minute Cloudflare WAF toggle identically to a 30-day firmware redesign.</span></li>
          <li><span class="vs-icon BEHIND">✕</span><span><strong>Misses compound exploit chains:</strong> Scores two <code>Medium</code> findings in isolation even when they chain into unauthenticated RCE.</span></li>
        </ul>
      </div>

      <div class="card vs-card" style="border-color:rgba(56,189,248,0.4);">
        <div class="card-title"><span>Warfighter Tempo (Δt + CARVER-V + CISA SSVC)</span></div>
        <ul class="vs-list">
          <li><span class="vs-icon INSIDE">✓</span><span><strong>Integrates live exploitation signals:</strong> Combines CISA KEV, FIRST.org EPSS hazard rates (<code>λ_day</code>), and CWE weaponization priors into an auditable ordinal attacker clock (<code>τ_A</code>).</span></li>
          <li><span class="vs-icon INSIDE">✓</span><span><strong>Prunes dead noise deterministically:</strong> Strips test-only <code>devDependencies</code> and unimported packages via AST inspection and maps low-EPSS theoretical flaws to <code>TRACK</code>.</span></li>
          <li><span class="vs-icon INSIDE">✓</span><span><strong>Inspects your actual guardrails:</strong> Verifies real CI test runners, AST tests, WAF/Ingress/IAM/feature flags (with anti-gaming checks) to estimate Mitigation Tempo (<code>MT:1–5</code>).</span></li>
          <li><span class="vs-icon INSIDE">✓</span><span><strong>Surfaces an 80% containment option now:</strong> Models the 14-day EPSS exploitation-activity exposure drop of deploying a fast guardrail today instead of waiting for a full refactor.</span></li>
        </ul>
      </div>
    </div>

    <div class="grid-3" style="margin-top:22px;">
      <a class="proof-card" href="/ledger?tag=silent_killer">
        <div>
          <span class="badge-mini badge-kev">551 Snapshot Groupings</span>
          <h3 style="font-size:17px;margin:10px 0 6px;">Silent Killers</h3>
          <p style="font-size:13.5px;color:var(--muted);">Current-snapshot threat-intel-assisted ledger grouping of <code>CVSS &lt; 7.0</code> entries flagged by live KEV/EPSS signals — elevated by Δt to <code>ACT</code> / <code>ATTEND</code>.</p>
        </div>
        <span style="font-family:var(--mono);font-size:12px;color:var(--cyan);">Inspect Silent Killers in Ledger →</span>
      </a>
      <a class="proof-card" href="/ledger?tag=paper_tiger">
        <div>
          <span class="badge-mini badge-green">8,146 Snapshot Groupings</span>
          <h3 style="font-size:17px;margin:10px 0 6px;">Paper Tigers</h3>
          <p style="font-size:13.5px;color:var(--muted);">Current-snapshot threat-intel-assisted ledger grouping of <code>CVSS 9.0–10.0</code> entries with low EPSS and no current KEV/PoC signal — compressed cleanly to <code>TRACK</code> (not an absolute proof against private exploitation).</p>
        </div>
        <span style="font-family:var(--mono);font-size:12px;color:var(--cyan);">Inspect Paper Tigers in Ledger →</span>
      </a>
      <a class="proof-card" href="/ledger?tag=infamy">
        <div>
          <span class="badge-mini badge-amber">43 Historic Breaches</span>
          <h3 style="font-size:17px;margin:10px 0 6px;">Hall of Infamy</h3>
          <p style="font-size:13.5px;color:var(--muted);">Heartbleed, Log4Shell, MOVEit, XZ Backdoor, Next.js — see side-by-side how modern Prod (<code>MT:4</code>) vs Legacy HVA (<code>MT:2</code>) fares.</p>
        </div>
        <span style="font-family:var(--mono);font-size:12px;color:var(--cyan);">Inspect Hall of Infamy →</span>
      </a>
    </div>
  </div>
</section>

<section class="section section-border" id="how-it-works">
  <div class="container">
    <div class="eyebrow">How It Works</div>
    <h2 class="section-title">Two ways to adopt — drop-in <code>/MT</code> overlay or full <code>CARVER-V</code> engine.</h2>
    <p class="section-lead">
      Keep CVSS in your compliance pipeline if you have to — just append <code>/MT:1–5</code>. Or point <code>delta-t</code> at any repo for deterministic 6-axis targeting and CISA SSVC decisions.
    </p>

    <div class="grid-2">
      <div class="card">
        <div class="card-title"><span>1. Mitigation Tempo (/MT:1–5)</span><span class="badge-mini">Trojan-Horse Drop-In</span></div>
        <p style="font-size:14px;color:var(--text-2);margin-bottom:10px;">
          Append <code>/MT:&lt;1-5&gt;</code> to any CVSS v3.1, CVSS v4.0, or numeric <code>CBS</code> score (e.g. <code>CVSS:3.1/.../MT:5</code> or <code>CBS:8.8/MT:4</code>). Each tier maps to your defender time constant <code>τ_D</code>:
        </p>
        <div class="mt-ladder">
          <div class="mt-row"><span class="mt-tag mt5">MT:5</span><strong style="font-family:var(--mono);">&lt; 15 min</strong><span class="mt-mech">Autonomous: verified WAF/gateway rule, feature-flag kill switch, IAM clamp</span></div>
          <div class="mt-row"><span class="mt-tag mt4">MT:4</span><strong style="font-family:var(--mono);">&lt; 4 hours</strong><span class="mt-mech">Rapid: AST-verified test suite + automated CI/CD canary hotfix</span></div>
          <div class="mt-row"><span class="mt-tag mt3">MT:3</span><strong style="font-family:var(--mono);">24 – 72h</strong><span class="mt-mech">Standard: human code review &amp; scheduled engineering release</span></div>
          <div class="mt-row"><span class="mt-tag mt2">MT:2</span><strong style="font-family:var(--mono);">1 – 2 weeks</strong><span class="mt-mech">Heavy: multi-service dependency bump or coordinated migration</span></div>
          <div class="mt-row"><span class="mt-tag mt1">MT:1</span><strong style="font-family:var(--mono);">&gt; 30 days</strong><span class="mt-mech">Architectural: protocol, firmware, or hardware redesign</span></div>
        </div>
      </div>

      <div class="card">
        <div class="card-title"><span>2. CARVER-V 6-Axis Target Matrix</span><span class="badge-mini">96 Auditable Rules</span></div>
        <p style="font-size:14px;color:var(--text-2);margin-bottom:14px;">
          Adapted from U.S. Special Operations / DHS CARVER targeting, scored <code>1–5</code> per axis with anti-gaming AST checks and mapped directly to the official 36-row <strong>CISA SSVC</strong> tree:
        </p>
        <div class="grid-2" style="gap:10px;">
          <div class="axis-card">
            <div class="axis-head"><span class="axis-letter">C</span>Criticality</div>
            <div class="axis-desc">Mission tier (HVA/prod/sandbox), symbol-verified crown jewels (auth, KMS, billing, PII), and safety impact.</div>
          </div>
          <div class="axis-card">
            <div class="axis-head"><span class="axis-letter">A</span>Accessibility</div>
            <div class="axis-desc">CVSS Attack Vector, PR/UI, network exposure, and live import/<code>devDependency</code> reachability pruning.</div>
          </div>
          <div class="axis-card">
            <div class="axis-head"><span class="axis-letter">R</span>Recuperability</div>
            <div class="axis-desc">Irreversibility of compromise (<code>5</code> = burned keys/PII exfil; <code>1</code> = stateless restart).</div>
          </div>
          <div class="axis-card">
            <div class="axis-head"><span class="axis-letter">V</span>Vulnerability</div>
            <div class="axis-desc">207-CWE weaponization velocity, live CISA KEV, ransomware flags, FIRST EPSS, and PoC evidence.</div>
          </div>
          <div class="axis-card">
            <div class="axis-head"><span class="axis-letter">E</span>Effect</div>
            <div class="axis-desc">Blast radius: HVA &amp; data tier for services; 30d PyPI/npm/crates.io downloads + forks for libraries.</div>
          </div>
          <div class="axis-card">
            <div class="axis-head"><span class="axis-letter">Rz</span>Recognizability</div>
            <div class="axis-desc">Scanner/LLM discoverability, visibility-aware (public/private/offline), and threat-feed indexing.</div>
          </div>
        </div>
      </div>
    </div>

    <div class="card" style="margin-top:20px;border-color:rgba(167,139,250,0.38);">
      <div class="card-title">
        <span style="color:var(--violet);">3. Local-First Δt Fusion Center — Catching Exploit Chains</span>
        <span class="badge-mini badge-violet">SQLite + BYO-LLM · Fail-Closed</span>
      </div>
      <p style="font-size:14.5px;color:var(--text-2);max-width:860px;">
        Single-finding severity queues miss compound exploit chains where individually moderate findings combine across the same application surface into a high-impact compromise. The local Fusion Center (<code>delta-t ingest</code> → <code>fuse</code> → <code>ledger</code>) tracks findings across <code>company → app → repo → surface</code> using a deterministic <code>$0</code> CWE/CVSS prefilter paired with a fail-closed BYO-LLM verification sandwich:
      </p>
      <div class="fusion-flow">
        <div class="step-box">
          <div class="step-num">Step 1 · $0 Math Prefilter</div>
          <strong style="font-size:14px;">Prunes non-synergistic pairs in &lt;5ms</strong>
          <p style="font-size:13px;color:var(--muted);margin-top:6px;">Deterministic CWE role graphs &amp; anti-gaming rules block low-impact coattail hitchhiking and read-only-to-write false links.</p>
        </div>
        <div class="step-box">
          <div class="step-num">Step 2 · Mandatory BYO-API Proof</div>
          <strong style="font-size:14px;">"LLM Decides the Link"</strong>
          <p style="font-size:13px;color:var(--muted);margin-top:6px;">Calls your own key (Anthropic, OpenAI, DeepSeek, Gemini, Ollama, or custom proxy) to verify concrete handoff viability (<code>confidence ≥ 0.75</code>).</p>
        </div>
        <div class="step-box">
          <div class="step-num">Step 3 · Deterministic Re-Score</div>
          <strong style="font-size:14px;">"Math Decides the Score"</strong>
          <p style="font-size:13px;color:var(--muted);margin-top:6px;">The LLM never picks scores. FIRST.org CVSS v4.0 + CARVER-V writes an immutable <code>v1 → v2</code> diff and fires a Bold Red Escalation Alert.</p>
        </div>
      </div>
    </div>
  </div>
</section>

<section class="section section-border" id="quickstart">
  <div class="container">
    <div class="eyebrow">How To Use It</div>
    <h2 class="section-title">From install to your first triage in under 60 seconds.</h2>
    <p class="section-lead">
      Pure Python 3.10+ standard library — zero third-party packages, zero default phone-home. Pick your workflow below:
    </p>

    <div class="card">
      <div class="tabs" id="qs-tabs" role="tablist" aria-label="Quickstart workflows">
        <button class="tab-btn active" type="button" data-qs="cve">1. Single CVE / GHSA</button>
        <button class="tab-btn" type="button" data-qs="mt">2. Drop-In /MT Overlay</button>
        <button class="tab-btn" type="button" data-qs="batch">3. Trivy / Scanner Batch</button>
        <button class="tab-btn" type="button" data-qs="action">4. GitHub Action</button>
        <button class="tab-btn" type="button" data-qs="offline">5. Air-Gapped --offline</button>
        <button class="tab-btn" type="button" data-qs="fusion">6. Fusion Center (Chains)</button>
      </div>

      <div class="code-block">
        <div class="code-head">
          <span id="qs-title">Live point-and-shoot assessment against any GitHub repo or local directory</span>
          <button class="copy-btn" type="button" data-copy-target="qs-code">Copy Snippet</button>
        </div>
        <pre class="code-pre"><code id="qs-code"># Install via Homebrew (macOS &amp; Linux) — or see /docs#install for uv/pipx/pip/source
brew install ThatRetiredDude/tap/delta-t

# Assess any CVE or GHSA against a target repo (with optional &lt;5ms D1 mirror)
delta-t assess \\
  --repo vercel/next.js \\
  --cve CVE-2025-29927 \\
  --exposure internet \\
  --mission-tier prod \\
  --intel-mirror ${safeOrigin}</code></pre>
      </div>
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-top:14px;">
        <div id="qs-note" style="font-size:13px;color:var(--muted);">
          Returns <code>Δt</code>, deterministic <code>tempo_band</code> sensitivity band, <code>ρ</code>, full <code>CARVER-V/MT</code> vector + <code>mt_evidence_level</code>, authentic <code>CISA/CERT/CC SSVC</code> decision, 80% containment guardrail, and line-by-line audit trail.
        </div>
        <a href="/docs" style="font-family:var(--mono);font-size:12.5px;">Full CLI &amp; API Reference →</a>
      </div>
    </div>
  </div>
</section>

<section class="section-tight">
  <div class="container">
    <div class="cta-banner">
      <h2 class="section-title" style="margin-bottom:10px;">See it live — no install required.</h2>
      <p style="color:var(--text-2);max-width:620px;margin:0 auto 22px;">
        Score any GitHub repository and CVE on Cloudflare's edge in milliseconds, or search 28 years of pre-scored vulnerability history across 428,094 entries.
      </p>
      <div style="display:flex;justify-content:center;flex-wrap:wrap;gap:12px;">
        <a class="btn btn-primary" href="/triage">Open Live Triage Calculator →</a>
        <a class="btn btn-secondary" href="/ledger">Search 428k Historical Ledger</a>
        <a class="btn btn-secondary" href="/docs">Read Docs &amp; Edge API</a>
      </div>
    </div>
  </div>
</section>
`;

  const pageScript = `
const RACE_DATA = {
  inside: {
    tag: 'CVE-2025-29927 · Edge WAF',
    tauA: '30m (Active KEV)',
    tauD: '15m (MT:5 Autonomous)',
    barA: 24,
    barD: 12,
    dt: '+15m',
    dtCls: 'INSIDE',
    ooda: '2.00x INSIDE',
    oodaCls: 'INSIDE',
    ssvc: 'ACT',
    ssvcCls: 'ACT',
    explain: '<strong>Why SSVC is ACT while Tempo is INSIDE:</strong> Active exploitation demands immediate action, and your verified WAF/middleware guardrail (<code>MT:5 · 15m</code>) can land <em>before</em> automated scanners hit (<code>30m</code>) — cutting modeled 14-day exploitation-activity exposure by <strong>55%</strong> (EPSS pop. prior) while engineering ships the full patch.'
  },
  behind: {
    tag: 'CVE-2025-29927 · Legacy HVA',
    tauA: '30m (Active KEV)',
    tauD: '10d (MT:2 Heavy)',
    barA: 12,
    barD: 94,
    dt: '-10d',
    dtCls: 'BEHIND',
    ooda: '0.002x BEHIND',
    oodaCls: 'BEHIND',
    ssvc: 'ACT',
    ssvcCls: 'ACT',
    explain: '<strong>Adversary is inside your OODA loop:</strong> Without automated WAF/feature-flag containment, a 10-day coordinated rebuild (<code>MT:2</code>) will be overrun in 30 minutes. Delta t flags the emergency tempo deficit and prescribes an immediate gateway/middleware clamp.'
  },
  tiger: {
    tag: 'CVSS 9.8 · EPSS 0.04%',
    tauA: '10d (No PoC / KEV)',
    tauD: '4h (MT:4 Rapid CI)',
    barA: 88,
    barD: 16,
    dt: '+9.8d',
    dtCls: 'INSIDE',
    ooda: '60.0x INSIDE',
    oodaCls: 'INSIDE',
    ssvc: 'TRACK',
    ssvcCls: 'TRACK',
    explain: '<strong>Paper Tiger compressed:</strong> Legacy triage would wake engineers up at 3 AM for a CVSS 9.8. With 0.04% EPSS, no KEV, no PoC, and fast CI/CD (<code>MT:4 · 4h</code>), you hold a massive +9.8d clock advantage — safely scheduled as <code>SSVC: TRACK</code>.'
  }
};

document.querySelectorAll('[data-race]').forEach(btn => {
  btn.addEventListener('click', () => {
    const key = btn.getAttribute('data-race');
    const s = RACE_DATA[key];
    if (!s) return;
    document.querySelectorAll('[data-race]').forEach(b => b.classList.toggle('active', b === btn));
    document.getElementById('race-tag').textContent = s.tag;
    document.getElementById('r-tau-a').textContent = s.tauA;
    document.getElementById('r-tau-d').textContent = s.tauD;
    document.getElementById('r-bar-a').style.width = s.barA + '%';
    document.getElementById('r-bar-d').style.width = s.barD + '%';
    const dtEl = document.getElementById('r-dt');
    dtEl.textContent = s.dt;
    dtEl.className = 'mini-kpi-val ' + s.dtCls;
    const oodaEl = document.getElementById('r-ooda');
    oodaEl.textContent = s.ooda;
    oodaEl.className = 'mini-kpi-val ' + s.oodaCls;
    const ssvcEl = document.getElementById('r-ssvc');
    ssvcEl.textContent = s.ssvc;
    ssvcEl.className = 'mini-kpi-val ' + s.ssvcCls;
    document.getElementById('r-explain').innerHTML = s.explain;
  });
});

const QS_SNIPPETS = {
  cve: {
    title: 'Live point-and-shoot assessment against any GitHub repo or local directory',
    code: \`# Install via Homebrew (macOS & Linux) — or see /docs#install for uv/pipx/pip/source
brew install ThatRetiredDude/tap/delta-t

# Assess any CVE or GHSA against a target repo (with optional <5ms D1 mirror)
delta-t assess \\\\
  --repo vercel/next.js \\\\
  --cve CVE-2025-29927 \\\\
  --exposure internet \\\\
  --mission-tier prod \\\\
  --intel-mirror ${cleanOrigin}\`,
    note: 'Returns Δt, deterministic tempo_band sensitivity band, ρ, full CARVER-V/MT vector + mt_evidence_level, authentic CISA/CERT/CC SSVC decision, 80% containment guardrail, and line-by-line audit trail.'
  },
  mt: {
    title: 'Keep CVSS in your compliance pipeline — append standalone /MT:1-5',
    code: \`# Append /MT:<1-5> onto an existing CVSS v3.1 / v4.0 vector:
delta-t assess --repo . --cwe CWE-78 \\\\
  --cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" --mt-only

# Or use a numeric-only CVSS Base Score (honest CBS — never fabricates vector letters):
delta-t assess --repo . --cwe CWE-89 --cvss 8.8 --mt-overlay-mode hybrid --mt-only\`,
    note: 'Emits CVSS:3.1/.../MT:4 or CBS:8.8/MT:4 cleanly in text, JSON, or Markdown without replacing existing compliance tools.'
  },
  batch: {
    title: 'Ingest Trivy, Grype, OSV-Scanner, Dependabot, pip-audit, or SARIF in one pass',
    code: \`# Scans your repo once, prunes devDependencies & unimported packages, batch-queries EPSS/KEV:
delta-t batch \\\\
  --repo . \\\\
  --from trivy-results.json \\\\
  --exposure internet \\\\
  --mission-tier prod \\\\
  --sarif-out delta-t-batch.sarif \\\\
  --fail-on ACT \\\\
  --fail-on-tempo BEHIND\`,
    note: 'Auto-detects 7 scanner formats, eliminates test-only devDependency false alarms (A-DEV-DEP-ONLY), and ranks findings warfighter-first.'
  },
  action: {
    title: 'Reusable GitHub Action with PR summary, SARIF v2.1.0, and 2D policy gates',
    code: \`- name: Evaluate Δt, CARVER-V & CISA SSVC
  uses: ThatRetiredDude/delta-t@main
  with:
    target-repo: "."
    scanner-report: "trivy-results.json"
    exposure: "internet"
    mission-tier: "prod"
    comment: "true"
    sarif-file: "delta-t.sarif"
    fail-on-ssvc: "ACT"
    fail-on-tempo: "BEHIND"\`,
    note: 'Zero pip installs on runners. Posts sticky PR triage tables and uploads SARIF v2.1.0 straight to GitHub Code Scanning.'
  },
  offline: {
    title: '100% air-gapped enclave mode (zero outbound network sockets)',
    code: \`delta-t assess \\\\
  --repo /srv/src/monorepo \\\\
  --path services/auth-gateway \\\\
  --cwe CWE-89 \\\\
  --cvss "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y" \\\\
  --mission-tier hvasset \\\\
  --data secrets-pii \\\\
  --kev-file /opt/feeds/known_exploited_vulnerabilities.json \\\\
  --offline\`,
    note: 'Passing --offline completely disables outbound HTTP. Works with monorepo subpaths (--path) and local CISA KEV snapshots.'
  },
  fusion: {
    title: 'Local-first Fusion Center — detect multi-finding exploit chains with your own LLM',
    code: \`# 0. Copy .env.example to .env (Anthropic, OpenAI, DeepSeek, Gemini, Ollama, or custom URL)
cp .env.example .env

# 1. Ingest individual submissions (auto-fuses every N=5 submissions per scope):
delta-t ingest --repo owner/payments-api --company acme --app checkout \\\\
  --surface /v1/webhook/preview --cwe CWE-918 \\\\
  --cvss "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:L/SI:N/SA:N" \\\\
  --fuse-every 5 --report-dir ./reports

# 2. Run on-demand LLM-gated Chain Fusion (exit 3 on verified escalation):
delta-t fuse --scope owner/payments-api --report-dir ./reports --fail-on-escalation

# 3. Inspect immutable v1 -> v2 audit trails & verified exploit chains:
delta-t ledger --repo owner/payments-api --escalated-only\`,
    note: 'Fail-closed: without BYO-API LLM verification (confidence >= 0.75), zero v2 rewrites and zero false red alerts occur.'
  }
};

document.querySelectorAll('[data-qs]').forEach(btn => {
  btn.addEventListener('click', () => {
    const key = btn.getAttribute('data-qs');
    const item = QS_SNIPPETS[key];
    if (!item) return;
    document.querySelectorAll('[data-qs]').forEach(b => b.classList.toggle('active', b === btn));
    document.getElementById('qs-title').textContent = item.title;
    document.getElementById('qs-code').textContent = item.code;
    document.getElementById('qs-note').textContent = item.note;
  });
});

fetch('/api/v1/health')
  .then(r => r.ok ? r.json() : null)
  .then(h => {
    if (h?.d1?.ledger_count) {
      document.getElementById('stat-ledger').textContent = Number(h.d1.ledger_count).toLocaleString();
    }
  })
  .catch(() => {});
`;

  return renderPage({
    activeNav: "home",
    title: "Δt (delta-t) — Defender Tempo vs. Adversary Exploit Velocity",
    description:
      "Can your 80% containment guardrail land before an automated attacker exploits the bug? Time-margin vulnerability triage (Δt = τ_A − τ_D), CARVER-V, Mitigation Tempo (/MT), and CISA SSVC.",
    canonicalPath: "/",
    origin,
    extraCss: HOME_CSS,
    bodyHtml,
    pageScript,
  });
}
