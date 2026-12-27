# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 ThatRetiredDude

"""Self-contained single-file Executive HTML Dossier renderer for Δt (delta-t).

Zero external CDN/JS/CSS dependencies; 100% Python >=3.10 standard library (`html`, `json`, `math`, `os`).
All dynamic text and attributes are escaped via `html.escape(..., quote=True)` and embedded JSON
neutralizes `</` sequences (`<\\/`) under a strict Content-Security-Policy meta tag.
"""

from __future__ import annotations

from datetime import datetime, timezone
import html
import json
import math
import os
from pathlib import Path
import sys
from typing import Any, Dict, List, Sequence, Tuple, Union

from ._version import __version__
from .batch import BatchAssessment

_CSP_META = (
    '<meta http-equiv="Content-Security-Policy" '
    "content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;\">"
)

_SSVC_COLORS: Dict[str, str] = {
    "ACT": "#ef4444",
    "IMMEDIATE": "#ef4444",
    "ATTEND": "#f97316",
    "OUT-OF-CYCLE": "#f97316",
    "TRACK*": "#eab308",
    "SCHEDULED": "#eab308",
    "TRACK": "#22c55e",
    "DEFER": "#22c55e",
}

_OODA_COLORS: Dict[str, str] = {
    "BEHIND": "#ef4444",
    "CONTESTED": "#f59e0b",
    "INSIDE": "#22c55e",
}

_MT_TAU_D_MINUTES: Dict[int, float] = {
    5: 15.0,
    4: 240.0,
    3: 2880.0,
    2: 14400.0,
    1: 43200.0,
}


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def _safe_json_for_script(obj: Any) -> str:
    """Serialize JSON safely for inline <script> blocks (escapes </, <!--, and line separators)."""
    raw = json.dumps(obj, ensure_ascii=True, allow_nan=False)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _is_os_alias_symlink(path: Path) -> bool:
    """Allow standard macOS top-level OS symlink aliases (/tmp, /var, /etc -> /private/*)."""
    return os.name == "posix" and sys.platform == "darwin" and str(path) in ("/tmp", "/var", "/etc")


def validate_no_symlink_ancestors(path: Union[str, Path], *, label: str = "output") -> Path:
    """Validate that path and every ancestor directory (except macOS OS aliases) are not symlinks."""
    target = Path(path).expanduser()
    if target.is_symlink():
        raise ValueError(f"Refusing to write {label} through symlink: {target}")
    abs_target = Path(os.path.abspath(str(target)))
    for anc in abs_target.parents:
        if _is_os_alias_symlink(anc):
            continue
        if anc.is_symlink():
            raise ValueError(f"Refusing to write {label} inside symlink directory: {anc}")
    return target


def write_text_file_safe(path: Union[str, Path], content: str, *, mode: int = 0o644) -> Path:
    """Write UTF-8 text to disk refusing symlinks (including ancestor symlinks) on POSIX & Windows."""
    target = validate_no_symlink_ancestors(path, label="output")
    abs_target = Path(os.path.abspath(str(target)))
    target.parent.mkdir(parents=True, exist_ok=True)
    if abs_target.parent.is_symlink() and not _is_os_alias_symlink(abs_target.parent):
        raise ValueError(f"Refusing to write output inside symlink directory: {target.parent}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(target), flags, mode)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    return target


def _render_quadrant_svg(points: Sequence[Dict[str, Any]]) -> str:
    """Render an inline SVG Δt Quadrant Scatter Plot (log10 τ_D on X vs log10 τ_A on Y)."""
    width, height = 760, 340
    pad_l, pad_r, pad_t, pad_b = 64, 28, 24, 48
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b

    # Log10 minute bounds: 10^1 (10m) to 10^4.8 (~63,000m / ~44d)
    min_log, max_log = 1.0, 4.8

    def _x(tau_d_min: float) -> float:
        lv = max(min_log, min(max_log, math.log10(max(1.0, tau_d_min))))
        return pad_l + ((lv - min_log) / (max_log - min_log)) * plot_w

    def _y(tau_a_min: float) -> float:
        lv = max(min_log, min(max_log, math.log10(max(1.0, tau_a_min))))
        return pad_t + plot_h - ((lv - min_log) / (max_log - min_log)) * plot_h

    # Diagonal parity band: rho = tau_a / tau_d => log10(tau_a) = log10(tau_d) + log10(rho)
    # INSIDE: rho >= 1.5 (+0.176), BEHIND: rho < 0.67 (-0.174)
    def _line_pts(offset_log: float) -> List[Tuple[float, float]]:
        pts: List[Tuple[float, float]] = []
        for step in range(40):
            lx = min_log + (max_log - min_log) * (step / 39.0)
            ly = lx + offset_log
            if min_log <= ly <= max_log:
                pts.append((_x(10 ** lx), _y(10 ** ly)))
        return pts

    inside_poly = (
        f"{pad_l:.1f},{pad_t:.1f} "
        + " ".join(f"{x:.1f},{y:.1f}" for x, y in _line_pts(math.log10(1.5)))
        + f" {pad_l + plot_w:.1f},{pad_t:.1f}"
    )
    behind_line = _line_pts(math.log10(0.67))
    behind_poly = (
        " ".join(f"{x:.1f},{y:.1f}" for x, y in behind_line)
        + f" {pad_l + plot_w:.1f},{pad_t + plot_h:.1f} {pad_l:.1f},{pad_t + plot_h:.1f}"
    )
    parity_pts = " ".join(f"{x:.1f},{y:.1f}" for x, y in _line_pts(0.0))

    ticks = [
        (15.0, "15m"),
        (60.0, "1h"),
        (240.0, "4h"),
        (1440.0, "1d"),
        (2880.0, "48h"),
        (14400.0, "10d"),
        (43200.0, "30d"),
    ]
    grid_svg: List[str] = []
    for val, lbl in ticks:
        gx = _x(val)
        gy = _y(val)
        grid_svg.append(
            f'<line x1="{gx:.1f}" y1="{pad_t}" x2="{gx:.1f}" y2="{pad_t + plot_h}" stroke="#1e293b" stroke-width="1"/>'
            f'<text x="{gx:.1f}" y="{pad_t + plot_h + 16}" fill="#94a3b8" font-size="10" text-anchor="middle">{lbl}</text>'
            f'<line x1="{pad_l}" y1="{gy:.1f}" x2="{pad_l + plot_w}" y2="{gy:.1f}" stroke="#1e293b" stroke-width="1"/>'
            f'<text x="{pad_l - 8}" y="{gy + 3:.1f}" fill="#94a3b8" font-size="10" text-anchor="end">{lbl}</text>'
        )

    dots_svg: List[str] = []
    for idx, pt in enumerate(points):
        try:
            tau_d = float(pt.get("tau_d_minutes") if pt.get("tau_d_minutes") is not None else 2880.0)
        except (TypeError, ValueError):
            tau_d = 2880.0
        if not math.isfinite(tau_d) or tau_d <= 0.0:
            tau_d = 2880.0
        try:
            tau_a = float(pt.get("tau_a_minutes") if pt.get("tau_a_minutes") is not None else 240.0)
        except (TypeError, ValueError):
            tau_a = 240.0
        if not math.isfinite(tau_a) or tau_a <= 0.0:
            tau_a = 240.0
        try:
            cvss_val = float(pt.get("cvss") if pt.get("cvss") is not None else 0.0)
        except (TypeError, ValueError):
            cvss_val = 0.0
        if not math.isfinite(cvss_val):
            cvss_val = 0.0
        # Tiny deterministic jitter so stacked points remain hoverable
        jx = ((idx % 5) - 2) * 3.0
        jy = (((idx // 5) % 5) - 2) * 3.0
        cx = max(pad_l + 6, min(pad_l + plot_w - 6, _x(tau_d) + jx))
        cy = max(pad_t + 6, min(pad_t + plot_h - 6, _y(tau_a) + jy))
        ssvc = str(pt.get("ssvc") or "TRACK")
        fill = _SSVC_COLORS.get(ssvc, "#38bdf8")
        stroke = "#ffffff" if pt.get("escalated") else "#0f172a"
        radius = 7 if pt.get("escalated") else 5.5
        tip = (
            f"{pt.get('id', '')} | SSVC={ssvc} | OODA={pt.get('ooda', '')} "
            f"| Δt={pt.get('delta_t_human', '')} | CVSS={cvss_val:.1f} | {pt.get('label', '')}"
        )
        dots_svg.append(
            f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{radius:.1f}" fill="{fill}" '
            f'stroke="{stroke}" stroke-width="1.5" opacity="0.92">'
            f"<title>{_esc(tip)}</title></circle>"
        )

    return (
        f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="Delta-t OODA Quadrant Scatter Plot" '
        'style="width:100%;max-width:760px;height:auto;background:#0b1220;border:1px solid #1e293b;border-radius:10px;">'
        f'<polygon points="{inside_poly}" fill="#22c55e" opacity="0.10"/>'
        f'<polygon points="{behind_poly}" fill="#ef4444" opacity="0.12"/>'
        + "".join(grid_svg)
        + f'<polyline points="{parity_pts}" fill="none" stroke="#f59e0b" stroke-width="1.5" stroke-dasharray="5,4"/>'
        + f'<text x="{pad_l + 12}" y="{pad_t + 18}" fill="#4ade80" font-size="11" font-weight="700">INSIDE (ρ ≥ 1.5x · Defender Wins)</text>'
        + f'<text x="{pad_l + plot_w - 12}" y="{pad_t + plot_h - 10}" fill="#f87171" font-size="11" font-weight="700" text-anchor="end">BEHIND (ρ &lt; 0.67x · Adversary Wins)</text>'
        + f'<text x="{pad_l + plot_w / 2:.1f}" y="{height - 8}" fill="#cbd5e1" font-size="11" text-anchor="middle">Defender 80% Guardrail Time τ_D (log scale)</text>'
        + f'<text x="16" y="{pad_t + plot_h / 2:.1f}" fill="#cbd5e1" font-size="11" text-anchor="middle" transform="rotate(-90 16 {pad_t + plot_h / 2:.1f})">Adversary Time τ_A (log scale)</text>'
        + "".join(dots_svg)
        + "</svg>"
    )


_BASE_CSS = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body {
  margin: 0; padding: 24px; background: #070b14; color: #e2e8f0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  line-height: 1.5;
}
.wrap { max-width: 1200px; margin: 0 auto; }
header {
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline;
  border-bottom: 1px solid #1e293b; padding-bottom: 14px; margin-bottom: 20px;
}
h1 { margin: 0; font-size: 1.45rem; color: #f8fafc; letter-spacing: 0.01em; }
.meta { color: #94a3b8; font-size: 0.85rem; }
.kpis {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px; margin-bottom: 22px;
}
.kpi {
  background: #0f172a; border: 1px solid #1e293b; border-radius: 10px; padding: 14px;
}
.kpi .lbl { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.06em; color: #94a3b8; }
.kpi .val { font-size: 1.55rem; font-weight: 700; margin-top: 4px; color: #f8fafc; }
.kpi.act .val { color: #f87171; }
.kpi.attend .val { color: #fb923c; }
.kpi.esc .val { color: #ef4444; }
.panel {
  background: #0f172a; border: 1px solid #1e293b; border-radius: 12px;
  padding: 16px 18px; margin-bottom: 20px;
}
.panel h2 { margin: 0 0 12px 0; font-size: 1.05rem; color: #f1f5f9; }
.controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 12px; }
input[type="search"] {
  background: #0b1220; border: 1px solid #334155; color: #e2e8f0; border-radius: 8px;
  padding: 7px 11px; min-width: 240px; font-size: 0.9rem;
}
.pill {
  background: #1e293b; color: #cbd5e1; border: 1px solid #334155; border-radius: 999px;
  padding: 5px 11px; font-size: 0.78rem; cursor: pointer; font-weight: 600;
}
.pill.active { background: #2563eb; border-color: #3b82f6; color: #ffffff; }
table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid #1e293b; vertical-align: top; }
th { color: #94a3b8; font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.05em; }
tr:hover td { background: #131c31; }
.badge {
  display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.73rem;
  font-weight: 700; letter-spacing: 0.03em; color: #0b1220;
}
.b-ACT, .b-IMMEDIATE { background: #ef4444; color: #fff; }
.b-ATTEND, .b-OUT-OF-CYCLE { background: #f97316; color: #0b1220; }
.b-TRACKS, .b-SCHEDULED { background: #eab308; color: #0b1220; }
.b-TRACK, .b-DEFER { background: #22c55e; color: #0b1220; }
.b-BEHIND { background: #7f1d1d; color: #fecaca; border: 1px solid #ef4444; }
.b-CONTESTED { background: #78350f; color: #fde68a; border: 1px solid #f59e0b; }
.b-INSIDE { background: #14532d; color: #bbf7d0; border: 1px solid #22c55e; }
.config-banner {
  background: #172554; border: 1px solid #3b82f6; border-left: 4px solid #60a5fa;
  border-radius: 8px; padding: 10px 14px; margin-bottom: 18px; font-size: 0.85rem; color: #dbeafe;
}
.chain-card {
  background: #1a0d12; border: 1px solid #991b1b; border-left: 4px solid #ef4444;
  border-radius: 8px; padding: 12px 14px; margin-bottom: 10px;
}
.chain-card .cid { font-weight: 700; color: #fca5a5; }
.playbook { font-size: 0.8rem; color: #cbd5e1; margin-top: 4px; }
code {
  background: #1e293b; color: #93c5fd; padding: 1px 5px; border-radius: 4px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 0.82em;
}
footer { color: #64748b; font-size: 0.78rem; text-align: center; margin-top: 24px; }
"""

_FILTER_JS = """
(function() {
  var activeSsvc = "ALL";
  var activeOoda = "ALL";
  var searchEl = document.getElementById("dt-search");
  var rows = Array.prototype.slice.call(document.querySelectorAll("tr.finding-row"));
  var countEl = document.getElementById("dt-visible-count");

  function applyFilters() {
    var q = (searchEl ? searchEl.value : "").trim().toLowerCase();
    var shown = 0;
    rows.forEach(function(tr) {
      var ssvc = tr.getAttribute("data-ssvc") || "";
      var ooda = tr.getAttribute("data-ooda") || "";
      var hay = (tr.getAttribute("data-search") || "").toLowerCase();
      var ok = (activeSsvc === "ALL" || ssvc === activeSsvc)
            && (activeOoda === "ALL" || ooda === activeOoda)
            && (!q || hay.indexOf(q) !== -1);
      tr.style.display = ok ? "" : "none";
      if (ok) shown += 1;
    });
    if (countEl) countEl.textContent = String(shown) + " / " + String(rows.length);
  }

  document.querySelectorAll(".pill[data-filter-ssvc]").forEach(function(btn) {
    btn.addEventListener("click", function() {
      activeSsvc = btn.getAttribute("data-filter-ssvc");
      document.querySelectorAll(".pill[data-filter-ssvc]").forEach(function(b) { b.classList.remove("active"); });
      btn.classList.add("active");
      applyFilters();
    });
  });

  document.querySelectorAll(".pill[data-filter-ooda]").forEach(function(btn) {
    btn.addEventListener("click", function() {
      activeOoda = btn.getAttribute("data-filter-ooda");
      document.querySelectorAll(".pill[data-filter-ooda]").forEach(function(b) { b.classList.remove("active"); });
      btn.classList.add("active");
      applyFilters();
    });
  });

  if (searchEl) searchEl.addEventListener("input", applyFilters);
  applyFilters();
})();
"""


def _ssvc_badge(decision: str) -> str:
    cls = "b-TRACKS" if decision == "TRACK*" else f"b-{_esc(decision)}"
    return f'<span class="badge {cls}">{_esc(decision)}</span>'


def _ooda_badge(status: str) -> str:
    return f'<span class="badge b-{_esc(status)}">{_esc(status)}</span>'


def _render_config_banner(config_applied: Any) -> str:
    if not isinstance(config_applied, dict) or not config_applied.get("source_path"):
        return ""
    src_p = str(config_applied["source_path"])
    ovs = config_applied.get("overrides")
    if isinstance(ovs, dict) and ovs:
        ovs_str = ", ".join(f"{k}={v}" for k, v in sorted(ovs.items()))
    else:
        ovs_str = "no active overrides"
    return (
        '<div class="config-banner">'
        f"<strong>Config Applied:</strong> <code>{_esc(src_p)}</code> ({_esc(ovs_str)})"
        "</div>\n"
    )


def _wrap_html_doc(
    *,
    title: str,
    subtitle: str,
    kpi_html: str,
    svg_html: str,
    chains_html: str,
    rows_html: str,
    embedded_summary: Dict[str, Any],
    ssvc_role: str = "coordinator",
    config_banner_html: str = "",
) -> str:
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    is_deployer = ssvc_role == "deployer"
    ssvc_buttons = (
        '    <button type="button" class="pill active" data-filter-ssvc="ALL">All SSVC</button>\n'
        '    <button type="button" class="pill" data-filter-ssvc="IMMEDIATE">IMMEDIATE</button>\n'
        '    <button type="button" class="pill" data-filter-ssvc="OUT-OF-CYCLE">OUT-OF-CYCLE</button>\n'
        '    <button type="button" class="pill" data-filter-ssvc="SCHEDULED">SCHEDULED</button>\n'
        '    <button type="button" class="pill" data-filter-ssvc="DEFER">DEFER</button>\n'
        if is_deployer
        else (
            '    <button type="button" class="pill active" data-filter-ssvc="ALL">All SSVC</button>\n'
            '    <button type="button" class="pill" data-filter-ssvc="ACT">ACT</button>\n'
            '    <button type="button" class="pill" data-filter-ssvc="ATTEND">ATTEND</button>\n'
            '    <button type="button" class="pill" data-filter-ssvc="TRACK*">TRACK*</button>\n'
            '    <button type="button" class="pill" data-filter-ssvc="TRACK">TRACK</button>\n'
        )
    )
    ssvc_col_th = "CERT/CC Deployer SSVC" if is_deployer else "CISA SSVC"
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"{_CSP_META}\n"
        f"<title>{_esc(title)}</title>\n"
        f"<style>{_BASE_CSS}</style>\n"
        "</head>\n<body>\n<div class=\"wrap\">\n"
        "<header>\n"
        f"  <div><h1>{_esc(title)}</h1><div class=\"meta\">{_esc(subtitle)}</div></div>\n"
        f"  <div class=\"meta\">Generated by <code>delta-t/{_esc(__version__)}</code> · {_esc(now_str)}</div>\n"
        "</header>\n"
        f"{config_banner_html}"
        f'<section class="kpis">{kpi_html}</section>\n'
        '<section class="panel">\n'
        "  <h2>Δt OODA Quadrant Scatter (τ_A vs. τ_D)</h2>\n"
        f"  <div>{svg_html}</div>\n"
        "</section>\n"
        + (
            '<section class="panel">\n'
            "  <h2>Verified Exploit Chains &amp; v1 → v2 Escalations</h2>\n"
            f"  {chains_html}\n"
            "</section>\n"
            if chains_html
            else ""
        )
        + '<section class="panel">\n'
        '  <h2>Prioritized Findings &amp; 80% Guardrail Playbooks (<span id="dt-visible-count"></span>)</h2>\n'
        '  <div class="controls">\n'
        '    <input id="dt-search" type="search" placeholder="Filter by ID, repo, CWE, title, guardrail...">\n'
        + ssvc_buttons
        + '    <button type="button" class="pill active" data-filter-ooda="ALL">All OODA</button>\n'
        '    <button type="button" class="pill" data-filter-ooda="BEHIND">BEHIND</button>\n'
        '    <button type="button" class="pill" data-filter-ooda="CONTESTED">CONTESTED</button>\n'
        '    <button type="button" class="pill" data-filter-ooda="INSIDE">INSIDE</button>\n'
        "  </div>\n"
        '  <div style="overflow-x:auto;">\n'
        "  <table>\n"
        "    <thead><tr>"
        "<th>Finding / Target</th><th>CWE &amp; CVSS</th><th>CARVER-V</th>"
        f"<th>MT / Δt</th><th>OODA</th><th>{ssvc_col_th}</th><th>80% Containment Guardrail</th>"
        "</tr></thead>\n"
        f"    <tbody>{rows_html}</tbody>\n"
        "  </table>\n"
        "  </div>\n"
        "</section>\n"
        "<footer>Self-contained offline Δt Executive Dossier · Apache-2.0 · Zero external assets</footer>\n"
        "</div>\n"
        f'<script id="delta-t-data" type="application/json">{_safe_json_for_script(embedded_summary)}</script>\n'
        f"<script>{_FILTER_JS}</script>\n"
        "</body>\n</html>\n"
    )


def render_batch_html(
    batch: BatchAssessment,
    *,
    title: str = "Δt Batch Triage Report",
) -> str:
    """Render a self-contained single-file executive HTML report for a `BatchAssessment`."""
    sc = batch.ssvc_counts
    oc = batch.ooda_counts
    is_deployer = batch.ssvc_role == "deployer"
    if is_deployer:
        ssvc_kpis = (
            f'<div class="kpi act"><div class="lbl">Deployer IMMEDIATE</div><div class="val">{sc["IMMEDIATE"]}</div></div>'
            f'<div class="kpi attend"><div class="lbl">Deployer OUT-OF-CYCLE</div><div class="val">{sc["OUT-OF-CYCLE"]}</div></div>'
        )
    else:
        ssvc_kpis = (
            f'<div class="kpi act"><div class="lbl">SSVC ACT</div><div class="val">{sc["ACT"]}</div></div>'
            f'<div class="kpi attend"><div class="lbl">SSVC ATTEND</div><div class="val">{sc["ATTEND"]}</div></div>'
        )
    kpi_html = (
        f'<div class="kpi"><div class="lbl">Findings</div><div class="val">{len(batch.assessments)}</div></div>'
        + ssvc_kpis
        + f'<div class="kpi esc"><div class="lbl">OODA BEHIND</div><div class="val">{oc["BEHIND"]}</div></div>'
        + f'<div class="kpi"><div class="lbl">Pre-Exploit Deficits</div><div class="val">{batch.pre_exploit_deficit_count}</div></div>'
        + f'<div class="kpi"><div class="lbl">Noise Compressed</div><div class="val">{batch.noise_reduction_pct:.1f}%</div></div>'
    )

    points: List[Dict[str, Any]] = []
    row_chunks: List[str] = []
    for a in batch.assessments:
        cv = a.carver_v
        mt = cv.mitigation_tempo
        ooda = cv.ooda
        fid = (
            a.advisory.cve_id
            if a.advisory and a.advisory.cve_id
            else (a.advisory.ghsa_id if a.advisory and a.advisory.ghsa_id else a.cwe.cwe_id)
        )
        pkg = a.extra_factors.get("package")
        pkg_s = f" · {pkg}" if isinstance(pkg, str) and pkg else ""
        summary_txt = (a.advisory.summary if a.advisory and a.advisory.summary else a.cwe.name) or ""
        tau_d = ooda.tau_d_minutes if ooda else float(mt.est_80pct_minutes)
        tau_a = ooda.tau_a_minutes if ooda else 240.0
        dt_h = ooda.delta_t_human if ooda else "—"
        ooda_s = ooda.status if ooda else "CONTESTED"

        points.append({
            "id": fid,
            "ssvc": cv.ssvc_decision,
            "ooda": ooda_s,
            "tau_d_minutes": tau_d,
            "tau_a_minutes": tau_a,
            "delta_t_human": dt_h,
            "cvss": a.cvss.effective_score,
            "escalated": cv.ssvc_decision in ("ACT", "IMMEDIATE"),
            "label": summary_txt[:80],
        })

        search_blob = f"{fid} {batch.target_repo} {a.cwe.cwe_id} {a.cwe.name} {pkg_s} {summary_txt} {mt.recommended_80pct_action}"
        row_chunks.append(
            f'<tr class="finding-row" data-ssvc="{_esc(cv.ssvc_decision)}" '
            f'data-ooda="{_esc(ooda_s)}" data-search="{_esc(search_blob)}">'
            f"<td><strong><code>{_esc(fid)}</code></strong><div class=\"meta\">{_esc(batch.target_repo)}{_esc(pkg_s)}</div>"
            f'<div class="playbook">{_esc(summary_txt[:140])}</div></td>'
            f"<td><code>{_esc(a.cwe.cwe_id)}</code><div class=\"meta\">CVSS v{_esc(a.cvss.version)} {_esc(f'{a.cvss.effective_score:.1f}')}</div></td>"
            f"<td><strong>{cv.raw_total}/30</strong><div class=\"meta\"><code>{_esc(cv.vector_string)}</code></div></td>"
            f"<td><code>MT:{mt.score}</code><div class=\"meta\">Δt {_esc(dt_h)}</div></td>"
            f"<td>{_ooda_badge(ooda_s)}</td>"
            f"<td>{_ssvc_badge(cv.ssvc_decision)}</td>"
            f"<td><div>{_esc(mt.recommended_80pct_action)}</div><div class=\"meta\">SLA: {_esc(cv.bod_22_01_sla)}</div></td>"
            "</tr>"
        )

    role_label = "CERT/CC Deployer SSVC v1.0.0" if is_deployer else "CISA Coordinator SSVC v2.0.3"
    return _wrap_html_doc(
        title=title,
        subtitle=f"Target: {batch.target_repo} · Source Format: {batch.source_format} · SSVC: {role_label} · Raw Findings: {batch.total_raw_findings}",
        kpi_html=kpi_html,
        svg_html=_render_quadrant_svg(points),
        chains_html="",
        rows_html="\n".join(row_chunks),
        embedded_summary={
            "kind": "batch",
            "ssvc_role": batch.ssvc_role,
            "config_applied": batch.config_applied,
            "target_repo": batch.target_repo,
            "source_format": batch.source_format,
            "counts": {"ssvc": sc, "ooda": oc, "total": len(batch.assessments)},
        },
        ssvc_role=batch.ssvc_role,
        config_banner_html=_render_config_banner(batch.config_applied),
    )


def render_ledger_html(
    snapshot: Dict[str, Any],
    *,
    title: str = "Δt Fusion Center Executive Dossier",
) -> str:
    """Render a self-contained single-file executive HTML dossier for a `FusionLedger.query_ledger()` snapshot."""
    subs: List[Dict[str, Any]] = list(snapshot.get("submissions") or [])
    chains: List[Dict[str, Any]] = list(snapshot.get("chains") or [])

    deployer_verbs = {"IMMEDIATE", "OUT-OF-CYCLE", "SCHEDULED", "DEFER"}
    active_verbs = {str((s.get("active") or {}).get("ssvc") or "") for s in subs if (s.get("active") or {}).get("ssvc")}
    ledger_role = "deployer" if (active_verbs and active_verbs <= deployer_verbs) else "coordinator"

    act_cnt = sum(1 for s in subs if (s.get("active") or {}).get("ssvc") in ("ACT", "IMMEDIATE"))
    att_cnt = sum(1 for s in subs if (s.get("active") or {}).get("ssvc") in ("ATTEND", "OUT-OF-CYCLE"))
    beh_cnt = sum(1 for s in subs if (s.get("active") or {}).get("ooda") == "BEHIND")
    esc_cnt = int(snapshot.get("escalated_submissions") or sum(1 for s in subs if int(s.get("current_version") or 1) > 1))

    urgent_lbl = "Deployer IMMEDIATE" if ledger_role == "deployer" else "SSVC ACT"
    elev_lbl = "Deployer OUT-OF-CYCLE" if ledger_role == "deployer" else "SSVC ATTEND"
    kpi_html = (
        f'<div class="kpi"><div class="lbl">Submissions</div><div class="val">{len(subs)}</div></div>'
        f'<div class="kpi esc"><div class="lbl">v1 → v2 Escalations</div><div class="val">{esc_cnt}</div></div>'
        f'<div class="kpi"><div class="lbl">Verified Chains</div><div class="val">{len(chains)}</div></div>'
        f'<div class="kpi act"><div class="lbl">{urgent_lbl}</div><div class="val">{act_cnt}</div></div>'
        f'<div class="kpi attend"><div class="lbl">{elev_lbl}</div><div class="val">{att_cnt}</div></div>'
        f'<div class="kpi esc"><div class="lbl">OODA BEHIND</div><div class="val">{beh_cnt}</div></div>'
    )

    chain_cards: List[str] = []
    for ch in chains:
        cid = ch.get("chain_id") or ""
        rule = ch.get("rule_id") or ""
        mode = ch.get("verification_mode") or "llm-verified"
        up_id = ch.get("upstream_id") or ""
        dn_id = ch.get("downstream_id") or ""
        c_vec = ch.get("compound_cvss_vector") or ""
        c_score = float(ch.get("compound_cvss_score") or 0.0)
        narr = ch.get("narrative") or ""
        chain_cards.append(
            '<div class="chain-card">'
            f'<div class="cid">{_esc(cid)} · {_esc(rule)} ({_esc(mode)}) — '
            f'<code>{_esc(up_id)}</code> → <code>{_esc(dn_id)}</code> · Compound CVSS <strong>{c_score:.1f}</strong></div>'
            f'<div class="meta"><code>{_esc(c_vec)}</code></div>'
            f'<div class="playbook">{_esc(narr)}</div>'
            "</div>"
        )

    points: List[Dict[str, Any]] = []
    row_chunks: List[str] = []
    for s in subs:
        sub_id = str(s.get("submission_id") or "")
        ext_ref = str(s.get("external_ref") or "")
        repo = str(s.get("repo") or "")
        surface = str(s.get("surface") or "*")
        sub_title = str(s.get("title") or "")
        cwe = str(s.get("cwe") or "")
        ver = int(s.get("current_version") or 1)
        v1 = s.get("v1") or {}
        act = s.get("active") or {}

        ssvc = str(act.get("ssvc") or "TRACK")
        ooda_s = str(act.get("ooda") or "CONTESTED")
        cvss_val = float(act.get("cvss") or 0.0)
        carver_val = int(act.get("carver_raw") or 0)
        mt_score = int(act.get("mt_score") or 3)
        tau_d = float(act.get("tau_d_minutes") or _MT_TAU_D_MINUTES.get(mt_score, 2880.0))
        tau_a = float(act.get("tau_a_minutes") or (60.0 if ooda_s == "BEHIND" else (tau_d if ooda_s == "CONTESTED" else tau_d * 3.0)))
        dt_h = str(act.get("delta_t_human") or ("—" if act.get("delta_t_minutes") is None else f"{act['delta_t_minutes']:+.0f}m"))
        guardrail = str(act.get("recommended_80pct_action") or "Deploy CWE-compatible 80% containment guardrail")
        sla = str(act.get("recommended_sla") or "")
        escalated = ver > 1

        points.append({
            "id": sub_id,
            "ssvc": ssvc,
            "ooda": ooda_s,
            "tau_d_minutes": tau_d,
            "tau_a_minutes": tau_a,
            "delta_t_human": dt_h,
            "cvss": cvss_val,
            "escalated": escalated,
            "label": sub_title[:80],
        })

        diff_html = ""
        if escalated:
            v1_cvss = float(v1.get("cvss") or 0.0)
            v1_carv = int(v1.get("carver_raw") or 0)
            v1_ssvc = str(v1.get("ssvc") or "")
            partners = ", ".join(str(p) for p in (act.get("chained_with") or []))
            diff_html = (
                f'<div class="playbook" style="color:#fca5a5;">'
                f'<strong>v1 → v{ver}</strong> ({_esc(act.get("chain_id") or "")} w/ {_esc(partners)}): '
                f"CVSS {v1_cvss:.1f} → {cvss_val:.1f} · CARVER {v1_carv} → {carver_val}/30 · SSVC {_esc(v1_ssvc)} → {_esc(ssvc)}"
                "</div>"
            )

        ref_tag = f" ({ext_ref})" if ext_ref and ext_ref != sub_id else ""
        search_blob = f"{sub_id} {ext_ref} {repo} {surface} {sub_title} {cwe} {guardrail} {act.get('chain_id') or ''}"
        row_chunks.append(
            f'<tr class="finding-row" data-ssvc="{_esc(ssvc)}" data-ooda="{_esc(ooda_s)}" data-search="{_esc(search_blob)}">'
            f"<td><strong><code>{_esc(sub_id)}</code></strong>{_esc(ref_tag)} <code>v{ver}</code>"
            f'<div class="meta">{_esc(repo)} :: {_esc(surface)}</div>'
            f'<div class="playbook">{_esc(sub_title[:140])}</div>{diff_html}</td>'
            f"<td><code>{_esc(cwe)}</code><div class=\"meta\">CVSS {cvss_val:.1f}</div></td>"
            f"<td><strong>{carver_val}/30</strong></td>"
            f"<td><code>MT:{mt_score}</code><div class=\"meta\">Δt {_esc(dt_h)}</div></td>"
            f"<td>{_ooda_badge(ooda_s)}</td>"
            f"<td>{_ssvc_badge(ssvc)}</td>"
            f"<td><div>{_esc(guardrail)}</div>"
            + (f'<div class="meta">SLA: {_esc(sla)}</div>' if sla else "")
            + "</td></tr>"
        )

    db_lbl = str(snapshot.get("db_path") or "fusion.db")
    return _wrap_html_doc(
        title=title,
        subtitle=f"Fusion Ledger: {db_lbl} · Total Submissions: {len(subs)} · Verified Chains: {len(chains)}",
        kpi_html=kpi_html,
        svg_html=_render_quadrant_svg(points),
        chains_html="\n".join(chain_cards),
        rows_html="\n".join(row_chunks),
        embedded_summary={
            "kind": "ledger",
            "ssvc_role": ledger_role,
            "total_submissions": len(subs),
            "escalated_submissions": esc_cnt,
            "total_chains": len(chains),
        },
        ssvc_role=ledger_role,
    )
