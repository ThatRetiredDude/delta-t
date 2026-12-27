// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ThatRetiredDude
// Shared layout, design system, navigation, footer, and security-safe HTML helpers for deltat.dev

export function escXml(raw) {
  return String(raw ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function normalizeSafeOrigin(raw) {
  try {
    const s = String(raw ?? "").trim();
    const u = new URL(s);
    if (
      (u.protocol === "https:" || u.protocol === "http:") &&
      /^[a-z0-9.-]+(?::\d{1,5})?$/i.test(u.host) &&
      (u.pathname === "/" || u.pathname === "") &&
      !u.search &&
      !u.hash &&
      !s.includes("`") &&
      !s.includes("${")
    ) {
      return `${u.protocol}//${u.host}`.toLowerCase();
    }
  } catch (_) {}
  return "https://deltat.dev";
}

export const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="100%" stop-color="#34d399"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" rx="14" fill="#080d18"/>
  <rect x="2" y="2" width="60" height="60" rx="12" fill="none" stroke="#1f3150" stroke-width="2"/>
  <path d="M12 46 L26 16 L40 46 Z" fill="none" stroke="url(#g)" stroke-width="4.5" stroke-linejoin="round"/>
  <path d="M47 18 V42 C47 45 49 46 53 46 M42 26 H53" fill="none" stroke="#f0f6fc" stroke-width="4" stroke-linecap="round"/>
</svg>`;

const SHARED_CSS = `
  :root {
    --bg: #060911;
    --bg-elev: #0c1220;
    --bg-card: #0f1729;
    --bg-card-hover: #141f36;
    --bg-well: #070b14;
    --border: #1d2a42;
    --border-hi: #2e446b;
    --text: #f0f6fc;
    --text-2: #b4c4dc;
    --muted: #7e92b0;
    --cyan: #38bdf8;
    --blue: #58a6ff;
    --green: #34d399;
    --amber: #fbbf24;
    --red: #f87171;
    --violet: #a78bfa;
    --mono: ui-monospace, "SF Mono", SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    --radius: 14px;
    --radius-sm: 9px;
    --shadow: 0 20px 50px rgba(0, 0, 0, 0.45);
  }
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  html { scroll-behavior: smooth; -webkit-text-size-adjust: 100%; color-scheme: dark; }
  * { scrollbar-width: thin; scrollbar-color: #253656 #080d18; }
  *::-webkit-scrollbar { width: 8px; height: 8px; }
  *::-webkit-scrollbar-track { background: #080d18; }
  *::-webkit-scrollbar-thumb { background: #253656; border-radius: 999px; border: 2px solid #080d18; }
  *::-webkit-scrollbar-thumb:hover { background: #38bdf8; }
  body {
    background:
      radial-gradient(ellipse 80% 50% at 50% -10%, rgba(56, 189, 248, 0.13), transparent 60%),
      radial-gradient(ellipse 50% 40% at 85% 15%, rgba(52, 211, 153, 0.07), transparent 55%),
      var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 15.5px;
    line-height: 1.6;
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    overflow-x: hidden;
  }
  a { color: var(--cyan); text-decoration: none; transition: color 0.15s ease; }
  a:hover { color: #7dd3fc; }
  code, pre { font-family: var(--mono); }
  code {
    background: rgba(56, 189, 248, 0.1);
    border: 1px solid rgba(56, 189, 248, 0.2);
    color: #bae6fd;
    padding: 1px 6px;
    border-radius: 5px;
    font-size: 0.88em;
  }
  pre code { background: none; border: none; padding: 0; color: inherit; font-size: inherit; }

  /* Sticky Navigation */
  .site-header {
    position: sticky;
    top: 0;
    z-index: 60;
    background: rgba(6, 9, 17, 0.84);
    backdrop-filter: blur(14px);
    -webkit-backdrop-filter: blur(14px);
    border-bottom: 1px solid var(--border);
  }
  .nav-inner {
    max-width: 1180px;
    margin: 0 auto;
    padding: 0 20px;
    height: 62px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
  }
  .brand {
    display: inline-flex;
    align-items: center;
    gap: 10px;
    color: var(--text);
    font-weight: 800;
    letter-spacing: -0.02em;
    font-size: 17px;
    white-space: nowrap;
  }
  .brand:hover { color: var(--text); }
  .brand-mark {
    width: 30px;
    height: 30px;
    border-radius: 8px;
    background: linear-gradient(135deg, rgba(56, 189, 248, 0.18), rgba(52, 211, 153, 0.16));
    border: 1px solid rgba(56, 189, 248, 0.4);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-family: var(--mono);
    font-size: 14px;
    font-weight: 800;
    color: var(--cyan);
  }
  .brand-ver {
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 600;
    color: var(--muted);
    background: var(--bg-card);
    border: 1px solid var(--border);
    padding: 2px 7px;
    border-radius: 999px;
  }
  .nav-links {
    display: flex;
    align-items: center;
    gap: 4px;
  }
  .nav-link {
    color: var(--text-2);
    font-size: 14px;
    font-weight: 500;
    padding: 7px 12px;
    border-radius: 8px;
    transition: background 0.15s ease, color 0.15s ease;
    white-space: nowrap;
  }
  .nav-link:hover { color: var(--text); background: rgba(255, 255, 255, 0.05); }
  .nav-link.active {
    color: var(--cyan);
    background: rgba(56, 189, 248, 0.12);
    font-weight: 600;
  }
  .nav-cta {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    margin-left: 8px;
    padding: 7px 13px;
    border-radius: 8px;
    background: var(--bg-card);
    border: 1px solid var(--border-hi);
    color: var(--text);
    font-size: 13.5px;
    font-weight: 600;
    white-space: nowrap;
  }
  .nav-cta:hover { border-color: var(--cyan); color: #fff; background: var(--bg-card-hover); }
  .menu-toggle {
    display: none;
    background: var(--bg-card);
    border: 1px solid var(--border);
    color: var(--text);
    border-radius: 8px;
    width: 38px;
    height: 38px;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    font-size: 18px;
  }
  .mobile-drawer {
    display: none;
    flex-direction: column;
    gap: 6px;
    padding: 12px 20px 18px;
    border-top: 1px solid var(--border);
    background: rgba(6, 9, 17, 0.98);
  }
  .mobile-drawer.open { display: flex; }
  .mobile-drawer .nav-link { padding: 10px 12px; }
  @media (max-width: 820px) {
    .nav-links { display: none; }
    .menu-toggle { display: inline-flex; }
  }

  /* Layout Containers */
  main { flex: 1; }
  .container { max-width: 1180px; margin: 0 auto; padding: 0 20px; }
  .section { padding: 64px 0; }
  .section-tight { padding: 36px 0; }
  .section-border { border-top: 1px solid var(--border); }
  .eyebrow {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-family: var(--mono);
    font-size: 12px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--cyan);
    margin-bottom: 12px;
  }
  .section-title {
    font-size: clamp(24px, 3.2vw, 34px);
    font-weight: 800;
    letter-spacing: -0.03em;
    line-height: 1.18;
    color: var(--text);
    margin-bottom: 12px;
  }
  .section-lead {
    font-size: 16px;
    color: var(--text-2);
    max-width: 720px;
    margin-bottom: 28px;
  }

  /* Cards & Grids */
  .card {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 22px 24px;
    box-shadow: var(--shadow);
    min-width: 0;
  }
  .card-subtle {
    background: var(--bg-elev);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 20px 22px;
    min-width: 0;
  }
  .card-title {
    font-family: var(--mono);
    font-size: 13px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--cyan);
    margin-bottom: 14px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }
  .grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 20px; }
  .grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 18px; }
  .grid-4 { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; }
  @media (max-width: 960px) {
    .grid-3 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .grid-4 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  @media (max-width: 680px) {
    .grid-2, .grid-3 { grid-template-columns: minmax(0, 1fr); }
    .card { padding: 18px 16px; }
    .section { padding: 44px 0; }
  }

  /* Buttons */
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    font-family: var(--sans);
    font-size: 14.5px;
    font-weight: 600;
    padding: 10px 18px;
    border-radius: 9px;
    border: 1px solid transparent;
    cursor: pointer;
    transition: all 0.15s ease;
    white-space: nowrap;
  }
  .btn-primary {
    background: linear-gradient(135deg, #0284c7, #2563eb);
    border-color: #38bdf8;
    color: #fff;
    box-shadow: 0 8px 24px rgba(2, 132, 199, 0.3);
  }
  .btn-primary:hover {
    background: linear-gradient(135deg, #0ea5e9, #3b82f6);
    color: #fff;
    transform: translateY(-1px);
  }
  .btn-secondary {
    background: var(--bg-card);
    border-color: var(--border-hi);
    color: var(--text);
  }
  .btn-secondary:hover {
    border-color: var(--cyan);
    background: var(--bg-card-hover);
    color: #fff;
  }
  .btn-sm {
    font-family: var(--mono);
    font-size: 11.5px;
    padding: 5px 10px;
    border-radius: 7px;
    background: #152036;
    border: 1px solid #2b3f63;
    color: #c7d7ee;
    cursor: pointer;
    white-space: nowrap;
    transition: all 0.15s ease;
  }
  .btn-sm:hover { border-color: var(--cyan); color: #fff; background: #1c2b47; }
  .btn-sm:disabled { opacity: 0.4; cursor: not-allowed; }
  .btn-sm.active {
    background: rgba(56, 189, 248, 0.18);
    border-color: var(--cyan);
    color: #fff;
    font-weight: 700;
  }

  /* Badges & Semantic Status */
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-family: var(--mono);
    font-size: 11.5px;
    padding: 4px 10px;
    border-radius: 999px;
    background: rgba(56, 189, 248, 0.1);
    border: 1px solid rgba(56, 189, 248, 0.28);
    color: #bae6fd;
  }
  .badge-mini {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 5px;
    font-family: var(--mono);
    font-size: 10.5px;
    font-weight: 700;
    background: #18233a;
    color: #bae6fd;
    border: 1px solid #2b3f63;
    margin-right: 4px;
    white-space: nowrap;
  }
  .badge-kev {
    background: rgba(248, 113, 113, 0.16);
    color: #fca5a5;
    border-color: rgba(248, 113, 113, 0.45);
  }
  .badge-green {
    background: rgba(52, 211, 153, 0.14);
    color: #6ee7b7;
    border-color: rgba(52, 211, 153, 0.35);
  }
  .badge-amber {
    background: rgba(251, 191, 36, 0.14);
    color: #fde68a;
    border-color: rgba(251, 191, 36, 0.35);
  }
  .badge-violet {
    background: rgba(167, 139, 250, 0.15);
    color: #ddd6fe;
    border-color: rgba(167, 139, 250, 0.38);
  }
  .BEHIND, .ACT, .IMMEDIATE { color: var(--red); font-weight: 700; }
  .CONTESTED, .ATTEND, .OUT-OF-CYCLE { color: var(--amber); font-weight: 700; }
  .INSIDE, .TRACK, .DEFER { color: var(--green); font-weight: 700; }
  .TRACK\\*, .SCHEDULED { color: #93c5fd; font-weight: 700; }

  /* Code Blocks & Copy Controls */
  .code-block {
    position: relative;
    background: var(--bg-well);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
  }
  .code-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 12px;
    background: #0b1120;
    border-bottom: 1px solid var(--border);
    font-family: var(--mono);
    font-size: 11.5px;
    color: var(--muted);
  }
  .code-pre {
    padding: 14px 16px;
    overflow-x: auto;
    font-family: var(--mono);
    font-size: 12.5px;
    line-height: 1.65;
    color: #dbeafe;
  }
  .copy-btn {
    font-family: var(--mono);
    font-size: 11px;
    padding: 4px 9px;
    border-radius: 6px;
    background: #142038;
    border: 1px solid #2b3f63;
    color: #bae6fd;
    cursor: pointer;
    white-space: nowrap;
  }
  .copy-btn:hover { border-color: var(--cyan); color: #fff; }
  .copy-btn.copied { border-color: var(--green); color: var(--green); }

  /* Forms & Tables */
  label.field-lbl {
    display: block;
    font-family: var(--mono);
    font-size: 11.5px;
    color: var(--text-2);
    margin: 12px 0 5px;
    font-weight: 600;
  }
  .field-hint {
    font-size: 12px;
    color: var(--muted);
    margin-top: 4px;
    line-height: 1.4;
  }
  input.ctrl, select.ctrl {
    width: 100%;
    min-width: 0;
    background: var(--bg-well);
    border: 1px solid #283a5c;
    color: var(--text);
    padding: 9px 11px;
    border-radius: 8px;
    font-family: var(--mono);
    font-size: 13px;
    transition: border-color 0.15s ease;
  }
  input.ctrl:focus, select.ctrl:focus {
    outline: none;
    border-color: var(--cyan);
    box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.15);
  }
  .table-wrap {
    width: 100%;
    overflow-x: auto;
    -webkit-overflow-scrolling: touch;
  }
  table.data-tbl {
    width: 100%;
    border-collapse: collapse;
    font-size: 12.5px;
  }
  table.data-tbl th, table.data-tbl td {
    text-align: left;
    padding: 10px 11px;
    border-bottom: 1px solid #1a263d;
    font-family: var(--mono);
    vertical-align: top;
  }
  table.data-tbl th {
    color: var(--muted);
    font-weight: 700;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    white-space: nowrap;
    background: rgba(7, 11, 20, 0.55);
  }
  table.data-tbl tr:hover td { background: rgba(56, 189, 248, 0.035); }
  .nowrap { white-space: nowrap; }

  /* Tabs */
  .tabs { display: flex; flex-wrap: wrap; gap: 7px; margin-bottom: 14px; }
  .tab-btn {
    background: #111a2e;
    border: 1px solid #253656;
    color: #c5d5ee;
    font-size: 12px;
    padding: 7px 12px;
    border-radius: 8px;
    cursor: pointer;
    font-family: var(--mono);
    transition: all 0.15s ease;
  }
  .tab-btn:hover { border-color: var(--cyan); color: #fff; }
  .tab-btn.active {
    background: rgba(56, 189, 248, 0.18);
    border-color: var(--cyan);
    color: #fff;
    font-weight: 700;
  }

  /* Strikethrough spunk quip */
  .strike-quip s {
    color: var(--muted);
    text-decoration-color: var(--red);
    text-decoration-thickness: 2px;
    opacity: 0.78;
  }
  .strike-quip .quip-sub {
    color: var(--amber);
    font-style: italic;
    font-weight: 600;
  }

  /* Footer */
  .site-footer {
    border-top: 1px solid var(--border);
    background: #05080f;
    padding: 44px 0 36px;
    margin-top: 56px;
  }
  .footer-grid {
    display: grid;
    grid-template-columns: 2fr 1fr 1fr;
    gap: 28px;
    margin-bottom: 28px;
  }
  @media (max-width: 760px) {
    .footer-grid { grid-template-columns: minmax(0, 1fr); }
  }
  .footer-col h3 {
    font-family: var(--mono);
    font-size: 11.5px;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    margin-bottom: 12px;
  }
  .footer-col ul { list-style: none; display: flex; flex-direction: column; gap: 8px; }
  .footer-col li a { color: var(--text-2); font-size: 14px; }
  .footer-col li a:hover { color: var(--cyan); }
  .footer-bottom {
    padding-top: 20px;
    border-top: 1px solid #131c2e;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px;
    font-size: 12.5px;
    color: var(--muted);
  }
`;

const SHARED_SCRIPT = `
function escHtml(s) {
  return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}
async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    if (btn) {
      const prev = btn.textContent;
      btn.textContent = 'Copied ✓';
      btn.classList.add('copied');
      setTimeout(() => { btn.textContent = prev; btn.classList.remove('copied'); }, 1600);
    }
  } catch (_) {}
}
document.addEventListener('click', (ev) => {
  const copyBtn = ev.target && ev.target.closest ? ev.target.closest('[data-copy]') : null;
  if (copyBtn) {
    const targetId = copyBtn.getAttribute('data-copy-target');
    const val = targetId ? (document.getElementById(targetId)?.textContent || '') : (copyBtn.getAttribute('data-copy') || '');
    copyText(val.trim(), copyBtn);
  }
});
(function initNav() {
  const btn = document.getElementById('nav-menu-btn');
  const drawer = document.getElementById('mobile-drawer');
  if (btn && drawer) {
    btn.addEventListener('click', () => {
      const open = drawer.classList.toggle('open');
      btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
  }
})();
`;

export function renderPage({
  activeNav = "home",
  title = "Δt (delta-t) — Defender Tempo vs. Adversary Exploit Velocity",
  description = "Can your 80% containment guardrail land before an automated attacker exploits the bug? Time-margin vulnerability triage (Δt = τ_A − τ_D), CARVER-V, Mitigation Tempo (/MT), and CISA SSVC.",
  canonicalPath = "/",
  origin = "https://deltat.dev",
  extraCss = "",
  bodyHtml = "",
  pageScript = "",
  scriptNonce = "",
}) {
  const safeOrigin = escXml(normalizeSafeOrigin(origin));
  const safeTitle = escXml(title);
  const safeDesc = escXml(description);
  const safeCanonical = `${safeOrigin}${escXml(canonicalPath)}`;
  const encodedBeaconPath = encodeURIComponent(String(canonicalPath || "/")).replace(/'/g, "%27");
  const navItems = [
    { id: "home", href: "/", label: "Overview" },
    { id: "triage", href: "/triage", label: "Live Triage" },
    { id: "ledger", href: "/ledger", label: "428k Ledger" },
    { id: "docs", href: "/docs", label: "Docs & API" },
  ];

  const desktopNav = navItems
    .map(
      (n) =>
        `<a class="nav-link${activeNav === n.id ? " active" : ""}" href="${n.href}">${n.label}</a>`
    )
    .join("");
  const mobileNav =
    navItems
      .map(
        (n) =>
          `<a class="nav-link${activeNav === n.id ? " active" : ""}" href="${n.href}">${n.label}</a>`
      )
      .join("") +
    `<a class="nav-link" href="https://github.com/ThatRetiredDude/delta-t" target="_blank" rel="noopener noreferrer">GitHub Repo ↗</a>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${safeTitle}</title>
<meta name="description" content="${safeDesc}">
<link rel="canonical" href="${safeCanonical}">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<meta property="og:type" content="website">
<meta property="og:title" content="${safeTitle}">
<meta property="og:description" content="${safeDesc}">
<meta property="og:url" content="${safeCanonical}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${safeTitle}">
<meta name="twitter:description" content="${safeDesc}">
<link rel="preload" as="image" href="/_dt/mark.gif?p=${encodedBeaconPath}&amp;m=preload">
<style>${SHARED_CSS}.dt-grid-mark{position:absolute;width:1px;height:1px;opacity:0;pointer-events:none;overflow:hidden;background-image:url("/_dt/grid.gif?p=${encodedBeaconPath}&m=css");}${extraCss}</style>
</head>
<body>
<header class="site-header">
  <div class="nav-inner">
    <a class="brand" href="/" aria-label="Delta t Home">
      <span class="brand-mark" aria-hidden="true">Δt</span>
      <span>delta-t</span>
      <span class="brand-ver">v0.3.4</span>
    </a>
    <nav class="nav-links" aria-label="Primary navigation">
      ${desktopNav}
      <a class="nav-cta" href="https://github.com/ThatRetiredDude/delta-t" target="_blank" rel="noopener noreferrer">GitHub ↗</a>
    </nav>
    <button class="menu-toggle" id="nav-menu-btn" type="button" aria-label="Toggle navigation menu" aria-expanded="false">☰</button>
  </div>
  <nav class="mobile-drawer" id="mobile-drawer" aria-label="Mobile navigation">
    ${mobileNav}
  </nav>
</header>

<main>
${bodyHtml}
</main>

<footer class="site-footer">
  <div class="container">
    <div class="footer-grid">
      <div class="footer-col">
        <a class="brand" href="/" style="margin-bottom:10px;">
          <span class="brand-mark" aria-hidden="true">Δt</span>
          <span>delta-t</span>
        </a>
        <p style="color:var(--muted);font-size:13.5px;max-width:440px;margin-top:8px;">
          Defender vs. Attacker Time Margin (<code>Δt = τ_A − τ_D</code>). Zero-dependency Python CLI, GitHub Action, local-first Exploit-Chain Fusion Center, and optional Cloudflare Edge Observatory.
        </p>
      </div>
      <div class="footer-col">
        <h3>Observatory</h3>
        <ul>
          <li><a href="/">Overview &amp; Quickstart</a></li>
          <li><a href="/triage">Live Edge Triage</a></li>
          <li><a href="/ledger">428k Historical Ledger</a></li>
          <li><a href="/docs">Docs, CLI &amp; Edge API</a></li>
        </ul>
      </div>
      <div class="footer-col">
        <h3>Open Source</h3>
        <ul>
          <li><a href="https://github.com/ThatRetiredDude/delta-t" target="_blank" rel="noopener noreferrer">GitHub Repository ↗</a></li>
          <li><a href="https://github.com/ThatRetiredDude/delta-t/wiki" target="_blank" rel="noopener noreferrer">Operator Wiki ↗</a></li>
          <li><a href="https://github.com/ThatRetiredDude/delta-t/blob/main/SPEC.md" target="_blank" rel="noopener noreferrer">Formal Draft SPEC.md ↗</a></li>
          <li><a href="https://github.com/ThatRetiredDude/delta-t/blob/main/SECURITY.md" target="_blank" rel="noopener noreferrer">Security Disclosure ↗</a></li>
        </ul>
      </div>
    </div>
    <div class="footer-bottom">
      <div>Apache License 2.0 · Copyright 2026 <code>@ThatRetiredDude</code> · Distributed "AS IS", without warranty of any kind.</div>
      <div>Edge Observatory powered by Cloudflare</div>
    </div>
    <span class="dt-grid-mark" aria-hidden="true"><img src="/_dt/pulse.gif?p=${encodedBeaconPath}&amp;m=img" alt="" width="1" height="1" decoding="async"></span>
  </div>
</footer>

<script${scriptNonce ? ` nonce="${escXml(scriptNonce)}"` : ""}>
${SHARED_SCRIPT}
${pageScript}
</script>
</body>
</html>`;
}
