// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ThatRetiredDude
// Δt (delta-t) 0.3.0 — Cloudflare Edge Companion (Observatory UI, D1 Intel Mirror, SVG Badges, Private R2 Vault & Telemetry)

import {
  CVSS4_LEVELS,
  CVSS4_LOOKUP,
  CVSS4_MAX_COMPOSED,
  CVSS4_MAX_SEVERITY,
  CWE_PROFILES,
  VRT_ALIASES,
  VRT_CATALOG,
} from "./engine_data.mjs";

const CISA_SSVC_TABLE = {
  "none|no|partial|low": "TRACK",
  "none|no|partial|medium": "TRACK",
  "none|no|partial|high": "TRACK",
  "none|no|total|low": "TRACK",
  "none|no|total|medium": "TRACK",
  "none|no|total|high": "TRACK*",
  "none|yes|partial|low": "TRACK",
  "none|yes|partial|medium": "TRACK",
  "none|yes|partial|high": "ATTEND",
  "none|yes|total|low": "TRACK",
  "none|yes|total|medium": "TRACK",
  "none|yes|total|high": "ATTEND",
  "poc|no|partial|low": "TRACK",
  "poc|no|partial|medium": "TRACK",
  "poc|no|partial|high": "TRACK*",
  "poc|no|total|low": "TRACK",
  "poc|no|total|medium": "TRACK*",
  "poc|no|total|high": "ATTEND",
  "poc|yes|partial|low": "TRACK",
  "poc|yes|partial|medium": "TRACK",
  "poc|yes|partial|high": "ATTEND",
  "poc|yes|total|low": "TRACK",
  "poc|yes|total|medium": "TRACK*",
  "poc|yes|total|high": "ATTEND",
  "active|no|partial|low": "TRACK",
  "active|no|partial|medium": "TRACK",
  "active|no|partial|high": "ATTEND",
  "active|no|total|low": "TRACK",
  "active|no|total|medium": "ATTEND",
  "active|no|total|high": "ACT",
  "active|yes|partial|low": "ATTEND",
  "active|yes|partial|medium": "ATTEND",
  "active|yes|partial|high": "ACT",
  "active|yes|total|low": "ATTEND",
  "active|yes|total|medium": "ACT",
  "active|yes|total|high": "ACT",
};

const MT_TAU_D = { 5: 15, 4: 240, 3: 2880, 2: 14400, 1: 43200 };
const MT_LABELS = {
  5: "AUTONOMOUS (<15m WAF / feature-flag / IAM guardrail)",
  4: "RAPID (<4h hotfix via automated CI/CD & canary rollout)",
  3: "STANDARD (24-72h engineering patch & review cycle)",
  2: "HEAVY (1-2w multi-service or coordinated migration)",
  1: "ARCHITECTURAL (>30d protocol / firmware redesign)",
};
const ADV_LADDER = [
  [1.0, 43200],
  [2.0, 14400],
  [3.0, 2880],
  [4.0, 240],
  [5.0, 60],
];

function resolveVrtEdge(raw) {
  if (!raw) return null;
  const norm = String(raw).trim().toUpperCase().replace(/[\s-]+/g, "_");
  const canonical = VRT_ALIASES[norm] || norm;
  return VRT_CATALOG[canonical] || null;
}

const CVE_STRICT_RE = /^CVE-\d{4}-\d{4,7}$/;
const GHSA_STRICT_RE = /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i;
const GH_OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const GH_REPO_RE = /^[A-Za-z0-9._-]{1,100}$/;
const CWE_STRICT_RE = /^CWE-\d{1,5}$/i;
const CVSS_TOKEN_RE = /^(?:\d{1,2}(?:\.\d+)?|CBS:\d{1,2}(?:\.\d+)?|CVSS:(?:3\.0|3\.1|4\.0)\/[A-Za-z0-9:./_-]+)$/i;
const VAULT_MAX_UPLOAD_BYTES = 25 * 1024 * 1024;
const TELEMETRY_MAX_BODY_BYTES = 4096;
const VAULT_SAFE_CONTENT_TYPES = new Set([
  "application/json",
  "application/sarif+json",
  "text/plain",
  "application/gzip",
  "application/octet-stream",
]);
const ALLOWED_OODA_STATUSES = new Set(["INSIDE", "CONTESTED", "BEHIND"]);
const ALLOWED_SSVC_DECISIONS = new Set(["ACT", "ATTEND", "TRACK*", "TRACK"]);
const ALLOWED_CVSS_VERSIONS = new Set(["3.0", "3.1", "4.0", "numeric"]);

function escapeXml(raw) {
  return String(raw ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function escapeLike(raw) {
  return String(raw ?? "").replace(/[\\%_]/g, ch => `\\${ch}`);
}

function parseGithubSlug(repoRaw) {
  const clean = String(repoRaw || "").trim().replace(/^https?:\/\/github\.com\//i, "").replace(/\/+$/, "");
  const parts = clean.split("/");
  if (parts.length !== 2) return null;
  const [owner, repo] = parts;
  if (!GH_OWNER_RE.test(owner) || !GH_REPO_RE.test(repo)) return null;
  if (owner === "." || owner === ".." || repo === "." || repo === ".." || repo.includes("..")) return null;
  return { owner, repo, slug: `${owner}/${repo}` };
}

function sanitizeRepoDisplay(repoRaw) {
  const parsed = parseGithubSlug(repoRaw);
  if (parsed) return parsed.slug;
  const cleaned = String(repoRaw || "local/target")
    .trim()
    .replace(/[^A-Za-z0-9._/-]/g, "")
    .replace(/\.{2,}/g, "")
    .replace(/^\/+|\/+$/g, "")
    .slice(0, 120);
  return cleaned || "local/target";
}

function normalizeCveOrGhsa(raw) {
  const s = String(raw || "").trim();
  if (!s) return null;
  const up = s.toUpperCase();
  if (CVE_STRICT_RE.test(up)) return { kind: "cve", id: up };
  if (GHSA_STRICT_RE.test(s)) return { kind: "ghsa", id: s.toLowerCase(), upper: up };
  return null;
}

function validateVaultKeyPath(rawSuffix) {
  let decoded;
  try {
    decoded = decodeURIComponent(rawSuffix);
  } catch (_) {
    return null;
  }
  if (!decoded || decoded.length > 512) return null;
  if (decoded.startsWith("/") || decoded.endsWith("/") || decoded.includes("\\") || decoded.includes("%")) return null;
  if (/[\x00-\x1f\x7f]/.test(decoded)) return null;
  const segments = decoded.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === ".." || seg.includes("..")) return null;
  }
  return decoded;
}

function sanitizeDownloadFilename(objKey) {
  const base = objKey.split("/").pop() || "object.bin";
  const safe = base.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "_").slice(0, 120);
  return safe || "object.bin";
}

function normalizeSafeVaultContentType(rawCt) {
  const mediaType = String(rawCt || "").split(";")[0].trim().toLowerCase();
  if (VAULT_SAFE_CONTENT_TYPES.has(mediaType)) return mediaType;
  return "application/octet-stream";
}

function safeDecodeParam(raw) {
  try {
    return { ok: true, value: decodeURIComponent(raw) };
  } catch (_) {
    return { ok: false, value: "" };
  }
}

async function readJsonObject(request, maxBytes = 65536) {
  const cl = request.headers.get("Content-Length");
  if (cl !== null) {
    const n = Number(cl);
    if (!Number.isFinite(n) || n < 0 || n > maxBytes) {
      return { ok: false, status: 413, error: `Request body exceeds maximum size (${maxBytes} bytes)` };
    }
  }
  let text;
  try {
    text = await request.text();
  } catch (_) {
    return { ok: false, status: 400, error: "Invalid request body" };
  }
  if (new TextEncoder().encode(text).byteLength > maxBytes) {
    return { ok: false, status: 413, error: `Request body exceeds maximum size (${maxBytes} bytes)` };
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (_) {
    return { ok: false, status: 400, error: "Invalid JSON payload" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, status: 400, error: "Expected a JSON object payload" };
  }
  return { ok: true, data: parsed };
}

class PayloadTooLargeError extends Error {}

function createBoundedStream(body, maxBytes) {
  if (!body) return null;
  let total = 0;
  return body.pipeThrough(
    new TransformStream({
      transform(chunk, controller) {
        total += chunk.byteLength;
        if (total > maxBytes) {
          controller.error(new PayloadTooLargeError(`Upload exceeds maximum allowed size of ${maxBytes} bytes`));
          return;
        }
        controller.enqueue(chunk);
      },
    })
  );
}

// Constant-time secret verification using Web Crypto SHA-256 + timingSafeEqual (no length timing leak)
async function verifyVaultKey(request, env) {
  const expected = env.VAULT_ACCESS_KEY;
  if (!expected || typeof expected !== "string") return false;
  const authHdr = request.headers.get("Authorization") || "";
  const keyHdr = request.headers.get("X-Delta-T-Key") || "";
  const provided = authHdr.startsWith("Bearer ") ? authHdr.slice(7).trim() : keyHdr.trim();
  if (!provided) return false;
  const enc = new TextEncoder();
  const [h1, h2] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(provided)),
    crypto.subtle.digest("SHA-256", enc.encode(expected)),
  ]);
  return crypto.subtle.timingSafeEqual(h1, h2);
}

function clamp(v, lo = 1, hi = 5) {
  return Math.max(lo, Math.min(hi, Math.round(v)));
}

function fmtDur(min) {
  const m = Math.abs(min);
  if (Math.round(m) < 60) return `${Math.round(m)}m`;
  const h = Math.round((m / 60) * 10) / 10;
  if (h < 48) return Number.isInteger(h) ? `${h}h` : `${h.toFixed(1)}h`;
  const d = Math.round((m / 1440) * 10) / 10;
  return Number.isInteger(d) ? `${d}d` : `${d.toFixed(1)}d`;
}

function fmtSigned(min) {
  return `${min >= 0 ? "+" : "-"}${fmtDur(min)}`;
}

function roundup31(val) {
  const intInput = Math.round(val * 100000);
  if (intInput % 10000 === 0) return intInput / 100000.0;
  return (Math.floor(intInput / 10000) + 1) / 10.0;
}

function parseCvssEdge(rawInput) {
  const raw = String(rawInput || "").trim().replace(/\/MT:[1-5]$/i, "");
  const cleanRaw = raw.replace(/^CBS:/i, "");
  if (/^\d{1,2}(\.\d+)?$/.test(cleanRaw)) {
    const sc = Math.max(0, Math.min(10, parseFloat(cleanRaw)));
    return { raw: String(sc), version: "numeric", base_score: sc, metrics_known: false, metrics: {} };
  }
  if (!/^CVSS:(?:3\.0|3\.1|4\.0)\/[A-Za-z0-9:./_-]+$/i.test(raw) && !/^[A-Za-z]{1,3}:[A-Za-z0-9]+(?:\/[A-Za-z]{1,3}:[A-Za-z0-9]+)*$/.test(raw)) {
    throw new Error("Invalid CVSS vector or numeric score");
  }
  const parts = raw.split("/");
  const head = parts[0] || "";
  const ver = head.startsWith("CVSS:") ? head.slice(5) : "3.1";
  const m = {};
  for (let i = head.startsWith("CVSS:") ? 1 : 0; i < parts.length; i++) {
    const [k, v] = parts[i].split(":");
    if (k && v) m[k] = v;
  }
  if (ver === "3.1" || ver === "3.0") {
    const av = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[m.AV || "N"] ?? 0.85;
    const ac = { L: 0.77, H: 0.44 }[m.AC || "L"] ?? 0.77;
    const scChanged = m.S === "C";
    const pr = (scChanged ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 })[m.PR || "N"] ?? 0.85;
    const ui = { N: 0.85, R: 0.62 }[m.UI || "N"] ?? 0.85;
    const c = { H: 0.56, L: 0.22, N: 0 }[m.C || "N"] ?? 0;
    const integ = { H: 0.56, L: 0.22, N: 0 }[m.I || "N"] ?? 0;
    const a = { H: 0.56, L: 0.22, N: 0 }[m.A || "N"] ?? 0;
    const iss = 1 - (1 - c) * (1 - integ) * (1 - a);
    const impact = scChanged ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
    const expl = 8.22 * av * ac * pr * ui;
    const base = impact <= 0 ? 0.0 : roundup31(Math.min(scChanged ? 1.08 * (impact + expl) : impact + expl, 10));
    return {
      raw: head.startsWith("CVSS:") ? raw : `CVSS:3.1/${raw}`,
      version: ver,
      base_score: Number(base.toFixed(1)),
      metrics_known: true,
      AV: m.AV || "N",
      AC: m.AC || "L",
      PR: m.PR || "N",
      UI: m.UI || "N",
      C: m.C || "N",
      I: m.I || "N",
      A: m.A || "N",
      subsequent_high: scChanged && (m.C === "H" || m.I === "H"),
      subsequent_any: scChanged && (m.C !== "N" || m.I !== "N" || m.A !== "N"),
      safety_impact: false,
      AU: null,
      E: m.E === "H" || m.E === "F" ? "A" : (m.E === "P" ? "P" : null),
    };
  }
  // Exact FIRST.org CVSS v4.0 MacroVector (EQ1-EQ6) + max-severity distance interpolation
  const cvss4Score = computeCvss4Edge(m);
  const vc = m.VC || "N", vi = m.VI || "N", va = m.VA || "N";
  const sc = m.SC || "N", si = m.SI || "N", sa = m.SA || "N";
  const safety = m.S === "P" || m.MSI === "S" || m.MSA === "S";
  return {
    raw,
    version: "4.0",
    base_score: cvss4Score.score,
    macro_vector: cvss4Score.macro,
    metrics_known: true,
    AV: m.AV || "N",
    AC: m.AC || "L",
    AT: m.AT || "N",
    PR: m.PR || "N",
    UI: m.UI || "N",
    C: vc,
    I: vi,
    A: va,
    subsequent_high: sc === "H" || si === "H" || safety,
    subsequent_any: sc !== "N" || si !== "N" || sa !== "N",
    safety_impact: safety,
    AU: m.AU || null,
    E: m.E || null,
  };
}

function cvss4Metric(selected, key) {
  const val = selected[key] || "X";
  if (key === "E" && val === "X") return "A";
  if ((key === "CR" || key === "IR" || key === "AR") && val === "X") return "H";
  const modKey = "M" + key;
  if (selected[modKey] && selected[modKey] !== "X") return selected[modKey];
  return val;
}

function computeCvss4Edge(selected) {
  const av = cvss4Metric(selected, "AV");
  const pr = cvss4Metric(selected, "PR");
  const ui = cvss4Metric(selected, "UI");
  const eq1 = (av === "N" && pr === "N" && ui === "N") ? 0 : ((av === "N" || pr === "N" || ui === "N") && av !== "P" ? 1 : 2);
  const ac = cvss4Metric(selected, "AC");
  const at = cvss4Metric(selected, "AT");
  const eq2 = (ac === "L" && at === "N") ? 0 : 1;
  const vc = cvss4Metric(selected, "VC");
  const vi = cvss4Metric(selected, "VI");
  const va = cvss4Metric(selected, "VA");
  const eq3 = (vc === "H" && vi === "H") ? 0 : ((vc === "H" || vi === "H" || va === "H") ? 1 : 2);
  const msi = cvss4Metric(selected, "MSI");
  const msa = cvss4Metric(selected, "MSA");
  const sc = cvss4Metric(selected, "SC");
  const si = cvss4Metric(selected, "SI");
  const sa = cvss4Metric(selected, "SA");
  const eq4 = (msi === "S" || msa === "S") ? 0 : ((sc === "H" || si === "H" || sa === "H") ? 1 : 2);
  const e = cvss4Metric(selected, "E");
  const eq5 = { A: 0, P: 1, U: 2 }[e] ?? 0;
  const cr = cvss4Metric(selected, "CR");
  const ir = cvss4Metric(selected, "IR");
  const ar = cvss4Metric(selected, "AR");
  const eq6 = ((cr === "H" && vc === "H") || (ir === "H" && vi === "H") || (ar === "H" && va === "H")) ? 0 : 1;

  const macro = `${eq1}${eq2}${eq3}${eq4}${eq5}${eq6}`;
  if ([vc, vi, va, sc, si, sa].every(v => v === "N")) {
    return { score: 0.0, macro };
  }
  const value = CVSS4_LOOKUP[macro];
  if (value === undefined) return { score: 0.0, macro };

  const sEq1 = CVSS4_LOOKUP[`${eq1 + 1}${eq2}${eq3}${eq4}${eq5}${eq6}`];
  const sEq2 = CVSS4_LOOKUP[`${eq1}${eq2 + 1}${eq3}${eq4}${eq5}${eq6}`];
  const sEq4 = CVSS4_LOOKUP[`${eq1}${eq2}${eq3}${eq4 + 1}${eq5}${eq6}`];
  const sEq5 = CVSS4_LOOKUP[`${eq1}${eq2}${eq3}${eq4}${eq5 + 1}${eq6}`];
  let sEq36;
  if (eq3 === 0 && eq6 === 0) {
    const left = CVSS4_LOOKUP[`${eq1}${eq2}${eq3}${eq4}${eq5}${eq6 + 1}`];
    const right = CVSS4_LOOKUP[`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`];
    sEq36 = (left !== undefined && right !== undefined) ? Math.max(left, right) : (left ?? right);
  } else if (eq3 === 1 && eq6 === 0) {
    sEq36 = CVSS4_LOOKUP[`${eq1}${eq2}${eq3}${eq4}${eq5}${eq6 + 1}`];
  } else if ((eq3 === 0 && eq6 === 1) || (eq3 === 1 && eq6 === 1)) {
    sEq36 = CVSS4_LOOKUP[`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6}`];
  } else {
    sEq36 = CVSS4_LOOKUP[`${eq1}${eq2}${eq3 + 1}${eq4}${eq5}${eq6 + 1}`];
  }

  const eq1Max = CVSS4_MAX_COMPOSED.eq1[String(eq1)] || [];
  const eq2Max = CVSS4_MAX_COMPOSED.eq2[String(eq2)] || [];
  const eq36Max = (CVSS4_MAX_COMPOSED.eq3[String(eq3)] || {})[String(eq6)] || [];
  const eq4Max = CVSS4_MAX_COMPOSED.eq4[String(eq4)] || [];
  const eq5Max = CVSS4_MAX_COMPOSED.eq5[String(eq5)] || [];

  let dists = null;
  outer: for (const m1 of eq1Max) {
    for (const m2 of eq2Max) {
      for (const m36 of eq36Max) {
        for (const m4 of eq4Max) {
          for (const m5 of eq5Max) {
            const maxMap = {};
            for (const tok of (m1 + m2 + m36 + m4 + m5).split("/")) {
              const idx = tok.indexOf(":");
              if (idx > 0) maxMap[tok.slice(0, idx)] = tok.slice(idx + 1);
            }
            const cur = {};
            let ok = true;
            for (const [k, lvls] of Object.entries(CVSS4_LEVELS)) {
              const diff = lvls[cvss4Metric(selected, k)] - lvls[maxMap[k]];
              if (!(diff >= 0)) { ok = false; break; }
              cur[k] = diff;
            }
            if (ok) { dists = cur; break outer; }
          }
        }
      }
    }
  }
  if (!dists) return { score: Math.round(value * 10) / 10, macro };

  const dEq1 = dists.AV + dists.PR + dists.UI;
  const dEq2 = dists.AC + dists.AT;
  const dEq36 = dists.VC + dists.VI + dists.VA + dists.CR + dists.IR + dists.AR;
  const dEq4 = dists.SC + dists.SI + dists.SA;
  const msEq1 = Number(CVSS4_MAX_SEVERITY.eq1[String(eq1)]);
  const msEq2 = Number(CVSS4_MAX_SEVERITY.eq2[String(eq2)]);
  const msEq36 = Number(CVSS4_MAX_SEVERITY.eq3eq6[String(eq3)][String(eq6)]);
  const msEq4 = Number(CVSS4_MAX_SEVERITY.eq4[String(eq4)]);

  let nExisting = 0;
  let normSum = 0;
  if (sEq1 !== undefined) { nExisting++; normSum += (value - sEq1) * (dEq1 / msEq1); }
  if (sEq2 !== undefined) { nExisting++; normSum += (value - sEq2) * (dEq2 / msEq2); }
  if (sEq36 !== undefined) { nExisting++; normSum += (value - sEq36) * (dEq36 / msEq36); }
  if (sEq4 !== undefined) { nExisting++; normSum += (value - sEq4) * (dEq4 / msEq4); }
  if (sEq5 !== undefined) { nExisting++; }
  const rawScore = Math.max(0, Math.min(10, value - (nExisting > 0 ? normSum / nExisting : 0)));
  return { score: Math.floor(rawScore * 10 + 0.5 + 1e-12) / 10, macro };
}

function computeOodaEdge({ mt, a, v, rz, in_kev, kev_ransomware, has_poc, epss, confidence = "high" }) {
  const tau_d = MT_TAU_D[mt] || 2880;
  let t_a = (a + v + rz) / 3.0;
  if (a === 1) t_a = Math.min(t_a, in_kev ? 3.0 : 2.0);
  else if (a === 2) t_a = Math.min(t_a, in_kev ? 3.5 : 2.8);
  t_a = Math.max(1.0, Math.min(5.0, t_a));
  let tau_a = ADV_LADDER[ADV_LADDER.length - 1][1];
  for (let i = 0; i < ADV_LADDER.length - 1; i++) {
    const [x0, y0] = ADV_LADDER[i];
    const [x1, y1] = ADV_LADDER[i + 1];
    if (x0 <= t_a && t_a <= x1) {
      const f = (t_a - x0) / (x1 - x0);
      tau_a = Math.pow(10, Math.log10(y0) + f * (Math.log10(y1) - Math.log10(y0)));
      break;
    }
  }
  if (kev_ransomware && a >= 4) tau_a = Math.min(tau_a, 15.0);
  else if (kev_ransomware && a === 3) tau_a = Math.min(tau_a, 30.0);
  else if (in_kev && a >= 4) tau_a = Math.min(tau_a, 30.0);
  else if (has_poc && a >= 4) tau_a = Math.min(tau_a, 120.0);
  tau_a = Math.round(tau_a * 10) / 10;

  const delta_t = tau_a - tau_d;
  const spread = confidence === "high" ? 0.25 : (confidence === "low" ? 0.60 : 0.40);
  const p10 = tau_a * (1 - spread) - tau_d * (1 + spread);
  const p90 = tau_a * (1 + spread) - tau_d * Math.max(0.2, 1 - spread);
  const rho = tau_a / tau_d;
  const log10_rho = Math.log10(Math.max(rho, 1e-6));
  const status = rho >= 1.5 ? "INSIDE" : (rho >= 0.67 ? "CONTESTED" : "BEHIND");

  let survival = null;
  if (typeof epss === "number" && Number.isFinite(epss) && epss >= 0 && epss <= 1) {
    if (epss === 1) {
      survival = { lambda_per_day: null, p_breach_14d_unmitigated: 1, p_breach_14d_guarded: 1, relative_14d_risk_reduction: 0 };
    } else if (epss === 0) {
      survival = { lambda_per_day: 0, p_breach_14d_unmitigated: 0, p_breach_14d_guarded: 0, relative_14d_risk_reduction: 0 };
    } else {
      const lamMin = -Math.log(1 - epss) / 43200.0;
      const p14 = 1 - Math.exp(-lamMin * 20160);
      const effMin = Math.min(tau_d, 20160) + 0.2 * Math.max(0, 20160 - tau_d);
      const pGuard = 1 - Math.exp(-lamMin * effMin);
      survival = {
        lambda_per_day: Number((lamMin * 1440).toFixed(6)),
        p_breach_14d_unmitigated: Number(p14.toFixed(5)),
        p_breach_14d_guarded: Number(pGuard.toFixed(5)),
        relative_14d_risk_reduction: p14 > 0 ? Number(((p14 - pGuard) / p14).toFixed(4)) : 0,
      };
    }
  }

  return {
    tau_d_minutes: tau_d,
    tau_d_human: fmtDur(tau_d),
    tau_a_minutes: tau_a,
    tau_a_human: fmtDur(tau_a),
    delta_t_minutes: Number(delta_t.toFixed(1)),
    delta_t_human: fmtSigned(delta_t),
    delta_t_p10_minutes: Number(p10.toFixed(1)),
    delta_t_p90_minutes: Number(p90.toFixed(1)),
    delta_t_ci_human: `[${fmtSigned(p10)} .. ${fmtSigned(p90)}]`,
    telemetry_confidence: confidence,
    kev_ransomware: Boolean(kev_ransomware),
    rho: Number(rho.toFixed(3)),
    log10_rho: Number(log10_rho.toFixed(3)),
    eta: 0.8,
    status,
    survival,
  };
}

async function lookupIntelD1(idRaw, env) {
  const parsed = normalizeCveOrGhsa(idRaw);
  if (!parsed) return null;
  const id = parsed.kind === "cve" ? parsed.id : parsed.upper;
  let kev = null, epss = null, adv = null;
  if (parsed.kind === "cve") {
    const [kRow, eRow, aRow] = await Promise.all([
      env.DB.prepare("SELECT * FROM kev_catalog WHERE cve_id = ?1").bind(id).first(),
      env.DB.prepare("SELECT * FROM epss_scores WHERE cve_id = ?1").bind(id).first(),
      env.DB.prepare("SELECT * FROM advisories WHERE cve_id = ?1 OR id = ?1").bind(id).first(),
    ]);
    kev = kRow;
    epss = eRow;
    adv = aRow;
  } else {
    adv = await env.DB.prepare("SELECT * FROM advisories WHERE id = ?1 OR ghsa_id = ?2").bind(id, parsed.id).first();
    if (adv?.cve_id) {
      const [kRow, eRow] = await Promise.all([
        env.DB.prepare("SELECT * FROM kev_catalog WHERE cve_id = ?1").bind(adv.cve_id).first(),
        env.DB.prepare("SELECT * FROM epss_scores WHERE cve_id = ?1").bind(adv.cve_id).first(),
      ]);
      kev = kRow;
      epss = eRow;
    }
  }

  // Live fallback + write-through D1 cache on miss (strictly validated CVE IDs only)
  if (!adv && parsed.kind === "cve") {
    try {
      const ghResp = await fetch(`https://api.github.com/advisories?cve_id=${encodeURIComponent(id)}`, {
        headers: {
          "User-Agent": "delta-t-edge/0.3.0",
          ...(env.GITHUB_TOKEN ? { Authorization: `Bearer ${env.GITHUB_TOKEN}` } : {}),
        },
        signal: AbortSignal.timeout(8000),
      });
      if (ghResp.ok) {
        const arr = await ghResp.json();
        if (Array.isArray(arr) && arr[0]) {
          const g = arr[0];
          const v4 = g.cvss_severities?.cvss_v4?.vector_string;
          const v3 = g.cvss_severities?.cvss_v3?.vector_string || g.cvss?.vector_string;
          const vec = v4 || v3 || null;
          const sc = (v4 ? g.cvss_severities?.cvss_v4?.score : g.cvss_severities?.cvss_v3?.score) ?? g.cvss?.score ?? null;
          const cwe = g.cwes?.[0]?.cwe_id || null;
          if (vec) {
            adv = {
              id,
              cve_id: id,
              ghsa_id: g.ghsa_id || null,
              cwe,
              cvss_version: v4 ? "4.0" : "3.1",
              cvss_vector: vec,
              base_score: sc,
              summary: String(g.summary || "").slice(0, 280),
            };
            await env.DB.prepare(
              "INSERT OR REPLACE INTO advisories (id, cve_id, ghsa_id, cwe, cvss_version, cvss_vector, base_score, summary, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
            ).bind(id, id, adv.ghsa_id, cwe, adv.cvss_version, vec, sc, adv.summary, new Date().toISOString()).run();
          }
        }
      }
    } catch (_) {}
  }
  // NVD v2.0 write-through fallback for non-OSS OS/appliance CVEs (Fortinet, Ivanti, Cisco, Exchange, Kernel)
  if (!adv && parsed.kind === "cve") {
    try {
      const nvdResp = await fetch(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(id)}`, {
        headers: { "User-Agent": "delta-t-edge/0.3.0" },
        signal: AbortSignal.timeout(8000),
      });
      if (nvdResp.ok) {
        const nd = await nvdResp.json();
        const cveObj = nd?.vulnerabilities?.[0]?.cve;
        if (cveObj) {
          const m = cveObj.metrics || {};
          const m4 = m.cvssMetricV40?.[0]?.cvssData;
          const m31 = m.cvssMetricV31?.[0]?.cvssData;
          const m30 = m.cvssMetricV30?.[0]?.cvssData;
          const chosen = m4 || m31 || m30;
          const ver = m4 ? "4.0" : (m31 ? "3.1" : "3.0");
          let cwe = null;
          for (const w of cveObj.weaknesses || []) {
            for (const d of w.description || []) {
              if (/^CWE-\d+$/.test(d.value || "")) { cwe = d.value; break; }
            }
            if (cwe) break;
          }
          const desc = (cveObj.descriptions || []).find(d => d.lang === "en")?.value || "";
          if (chosen?.vectorString) {
            adv = {
              id,
              cve_id: id,
              ghsa_id: null,
              cwe,
              cvss_version: ver,
              cvss_vector: chosen.vectorString,
              base_score: chosen.baseScore ?? null,
              summary: String(desc).slice(0, 280),
            };
            await env.DB.prepare(
              "INSERT OR REPLACE INTO advisories (id, cve_id, ghsa_id, cwe, cvss_version, cvss_vector, base_score, summary, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
            ).bind(id, id, null, cwe, ver, adv.cvss_vector, adv.base_score, adv.summary, new Date().toISOString()).run();
          }
        }
      }
    } catch (_) {}
  }
  if (!epss && parsed.kind === "cve") {
    try {
      const er = await fetch(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(id)}`, {
        headers: { "User-Agent": "delta-t-edge/0.3.0" },
        signal: AbortSignal.timeout(8000),
      });
      if (er.ok) {
        const ed = await er.json();
        const row = ed?.data?.[0];
        if (row) {
          epss = { cve_id: id, epss: parseFloat(row.epss), percentile: parseFloat(row.percentile), score_date: row.date };
          await env.DB.prepare(
            "INSERT OR REPLACE INTO epss_scores (cve_id, epss, percentile, score_date, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)"
          ).bind(id, epss.epss, epss.percentile, epss.score_date || "", new Date().toISOString()).run();
        }
      }
    } catch (_) {}
  }
  return { id, kev, epss, advisory: adv };
}

async function inspectGithubRepoLight(repoRaw, env) {
  const parsed = parseGithubSlug(repoRaw);
  if (!parsed) {
    return { full_name: sanitizeRepoDisplay(repoRaw), visibility: "unknown", confidence: "medium", stars: null, forks: null, has_ci: true, has_tests: true, has_guard: false };
  }
  const encOwner = encodeURIComponent(parsed.owner);
  const encRepo = encodeURIComponent(parsed.repo);
  const headers = {
    "User-Agent": "delta-t-edge/0.3.0",
    ...(env.GITHUB_TOKEN ? { Authorization: `Bearer ${env.GITHUB_TOKEN}` } : {}),
  };
  try {
    const r = await fetch(`https://api.github.com/repos/${encOwner}/${encRepo}`, {
      headers,
      cf: { cacheTtl: 900, cacheEverything: true },
      signal: AbortSignal.timeout(8000),
    });
    if (!r.ok) {
      return { full_name: parsed.slug, visibility: "unknown", confidence: "medium", stars: null, forks: null, has_ci: true, has_tests: true, has_guard: false };
    }
    const meta = await r.json();
    const branch = meta.default_branch || "main";
    let has_ci = false, has_tests = false, has_guard = false;
    const tr = await fetch(`https://api.github.com/repos/${encOwner}/${encRepo}/git/trees/${encodeURIComponent(branch)}?recursive=1`, {
      headers,
      cf: { cacheTtl: 900, cacheEverything: true },
      signal: AbortSignal.timeout(8000),
    });
    if (tr.ok) {
      const td = await tr.json();
      for (const item of td.tree || []) {
        const p = String(item.path || "").toLowerCase();
        if (p.startsWith(".github/workflows/") && (p.endsWith(".yml") || p.endsWith(".yaml"))) has_ci = true;
        if ((p.includes("test/") || p.includes("tests/") || p.includes("__tests__/")) && !p.endsWith("__init__.py") && !p.endsWith("conftest.py")) has_tests = true;
        if (p.endsWith("wrangler.toml") || p.endsWith("wrangler.json") || p.endsWith("wrangler.jsonc") || p.endsWith("nginx.conf") || p.endsWith("envoy.yaml")) has_guard = true;
      }
    }
    return {
      full_name: sanitizeRepoDisplay(meta.full_name || parsed.slug),
      visibility: meta.private ? "private" : "public",
      confidence: "high",
      stars: meta.stargazers_count ?? 0,
      forks: meta.forks_count ?? 0,
      has_ci,
      has_tests,
      has_guard,
    };
  } catch (_) {
    return { full_name: parsed.slug, visibility: "unknown", confidence: "medium", stars: null, forks: null, has_ci: true, has_tests: true, has_guard: false };
  }
}

async function runEdgeAssessment(params, env) {
  const repoTarget = params.repo || "vercel/next.js";
  const exposure = ["internet", "auth-internet", "internal", "airgapped"].includes(params.exposure) ? params.exposure : "internet";
  const missionTier = ["hvasset", "prod", "internal", "sandbox"].includes(params.mission_tier) ? params.mission_tier : "prod";
  const dataSens = ["secrets-pii", "regulated", "standard", "public"].includes(params.data) ? params.data : "standard";
  const vrtPreset = resolveVrtEdge(params.vrt);

  const parsedCve = params.cve ? normalizeCveOrGhsa(params.cve) : null;
  if (params.cve && !parsedCve) {
    throw new Error("Invalid CVE/GHSA identifier format");
  }

  const [intel, repo] = await Promise.all([
    parsedCve ? lookupIntelD1(parsedCve.id, env) : Promise.resolve(null),
    inspectGithubRepoLight(repoTarget, env),
  ]);

  const rawCwe = params.cwe ? String(params.cwe).trim().toUpperCase() : null;
  if (rawCwe && !CWE_STRICT_RE.test(rawCwe)) {
    throw new Error("Invalid CWE format (expected CWE-<digits>)");
  }
  const cweId = String(rawCwe || intel?.advisory?.cwe || vrtPreset?.cwe || "CWE-863").toUpperCase();
  const cweNumKey = cweId.replace(/^CWE-/i, "");
  const cweProf = CWE_PROFILES[cweNumKey] || CWE_PROFILES[cweId] || {
    name: `${cweId} (Standard Heuristic Profile)`,
    family: "generic",
    r: 3,
    v: 3,
    rz: 3,
    e: 3,
    rebuild: false,
    hint: "Gate vulnerable code path via input validation clamp, IAM restriction, or feature toggle",
  };

  if (params.cvss !== undefined && params.cvss !== null && String(params.cvss).trim() !== "") {
    const cvssTrim = String(params.cvss).trim().replace(/\/MT:[1-5]$/i, "");
    if (!CVSS_TOKEN_RE.test(cvssTrim) && !/^[A-Za-z]{1,3}:[A-Za-z0-9]+(?:\/[A-Za-z]{1,3}:[A-Za-z0-9]+)*$/.test(cvssTrim)) {
      throw new Error("Invalid CVSS vector or numeric score");
    }
  }

  const cvssInput = params.cvss || intel?.advisory?.cvss_vector || vrtPreset?.cvss || "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N";
  const cvss = parseCvssEdge(cvssInput);

  const inKev = params.in_kev !== undefined ? Boolean(params.in_kev) : Boolean(intel?.kev);
  const kevRansomware = params.kev_ransomware !== undefined
    ? Boolean(params.kev_ransomware)
    : String(intel?.kev?.ransomware_use || "").toLowerCase() === "known";
  const epss = params.epss !== undefined && params.epss !== null && params.epss !== ""
    ? Number(params.epss)
    : (intel?.epss?.epss ?? vrtPreset?.epss ?? null);
  const epssPct = intel?.epss?.percentile ?? null;
  const hasPoc = params.has_poc !== undefined ? Boolean(params.has_poc) : Boolean(vrtPreset?.poc);

  const zeroImpact = cvss.metrics_known && cvss.base_score === 0.0 && !cvss.safety_impact;
  const lowOnlyImpact = cvss.metrics_known && cvss.base_score > 0 && cvss.C !== "H" && cvss.I !== "H" && cvss.A !== "H" && !cvss.subsequent_high && !cvss.safety_impact && !inKev;

  let C = missionTier === "hvasset" ? 5 : (missionTier === "prod" ? 4 : (missionTier === "internal" ? 3 : (missionTier === "sandbox" ? 1 : 2)));
  if (missionTier !== "sandbox") {
    if ((repo.forks || 0) >= 100) C = Math.max(C, 4);
    if ((repo.forks || 0) >= 2000) C = 5;
    if (dataSens === "secrets-pii") C = 5;
  }

  let A = cvss.metrics_known ? ({ N: 5, A: 3, L: 2, P: 1 }[cvss.AV] ?? 4) : (cvss.base_score >= 8 ? 4 : 3);
  if (cvss.metrics_known) {
    if (cvss.PR === "H") A -= 1;
    else if (cvss.PR === "L" && (cvss.UI === "R" || cvss.UI === "A")) A -= 1;
    if (cvss.UI === "R" || cvss.UI === "A" || cvss.UI === "P") A -= 1;
  }
  if (exposure === "airgapped") A = 1;
  else if (exposure === "internal") A = Math.min(A, 3);
  else if (exposure === "auth-internet") A = Math.min(A, 4);
  A = clamp(A);

  let R = cweProf.r;
  if (zeroImpact) R = 1;
  else if (cvss.metrics_known) {
    if (cvss.C === "H" && cvss.I === "H") R = Math.max(R, 5);
    else if (cvss.C === "H") R = Math.max(R, 4);
    else if (cvss.A === "H" && cvss.C === "N" && cvss.I === "N") R = Math.min(R, 2);
    else if (lowOnlyImpact && cvss.C === "N" && R > 2) R = 2;
    else if (lowOnlyImpact && R > 3) R = 3;
  }
  if (dataSens === "secrets-pii" && !zeroImpact && cweProf.family !== "availability") R = 5;
  R = clamp(R);

  let V = cweProf.v;
  if (cvss.metrics_known && (cvss.AC === "H" || cvss.AT === "P")) V -= 1;
  if (cvss.AU === "Y") V = Math.max(V, 5);
  else if (cvss.AU === "N" && !inKev && !hasPoc) V -= 1;
  if (kevRansomware || inKev || cvss.E === "A") V = 5;
  else if (hasPoc || cvss.E === "P") {
    const pocFriction = cvss.metrics_known && (cvss.AC === "H" || cvss.AT === "P" || cvss.UI === "R" || cvss.UI === "A");
    const pocFloor = (lowOnlyImpact && pocFriction) ? 3 : ((pocFriction || lowOnlyImpact) ? 4 : 5);
    V = Math.max(V, pocFloor);
  }
  if (typeof epss === "number") {
    if (epss >= 0.5) V = Math.max(V, 5);
    else if (epss >= 0.15 || (epssPct && epssPct >= 0.95 && epss >= 0.03)) V = Math.max(V, 4);
    else if (epss < 0.01 && !inKev && !hasPoc) V -= 1;
  }
  if (zeroImpact && !inKev && !hasPoc) V = 1;
  V = clamp(V);

  let E = zeroImpact ? 1 : (lowOnlyImpact ? Math.min(cweProf.e, 3) : cweProf.e);
  if (!zeroImpact) {
    if (missionTier === "hvasset") E = Math.max(E, cweProf.family === "availability" ? 4 : 5);
    else if (missionTier === "sandbox") E = Math.min(E, 2);
    if (cvss.subsequent_high && missionTier !== "sandbox") E = 5;
    if ((repo.forks || 0) >= 2000 && missionTier !== "sandbox") E = 5;
  }
  E = clamp(E);

  let Rz = cweProf.rz;
  if (repo.visibility === "public") Rz = Math.max(Rz, (repo.stars || 0) >= 1000 ? 5 : 4);
  if (inKev || kevRansomware || (typeof epss === "number" && epss >= 0.3)) Rz = 5;
  Rz = clamp(Rz);

  let mt = params.mt ? clamp(Number(params.mt)) : 2;
  if (!params.mt) {
    if (repo.has_ci) mt += 1;
    if (repo.has_tests) mt += 1;
    if ((repo.has_guard || params.waf) && !cweProf.rebuild) mt += 1;
    if (cweProf.rebuild && (cweProf.family !== "memory-safety" || !params.waf)) mt = Math.min(mt, 3);
    mt = clamp(mt);
  }

  const ssvcExp = inKev || cvss.E === "A" || (typeof epss === "number" && epss >= 0.7)
    ? "active"
    : (hasPoc || cvss.E === "P" || (typeof epss === "number" && epss >= 0.15) ? "poc" : "none");
  const ssvcAuto = cvss.AU === "Y" ? "yes" : (cvss.AU === "N" ? "no" : (A >= 4 && V >= 4 && Rz >= 4 ? "yes" : "no"));
  const ssvcTech = (cvss.C === "H" && cvss.I === "H") || cvss.subsequent_high || R >= 5 || (E >= 5 && R >= 4) ? "total" : "partial";
  const ssvcMiss = missionTier === "sandbox" ? "low" : (missionTier === "hvasset" || C >= 5 ? "high" : (C >= 3 ? "medium" : "low"));
  const ssvc = CISA_SSVC_TABLE[`${ssvcExp}|${ssvcAuto}|${ssvcTech}|${ssvcMiss}`] || "TRACK";

  const ooda = computeOodaEdge({
    mt,
    a: A,
    v: V,
    rz: Rz,
    in_kev: inKev,
    kev_ransomware: kevRansomware,
    has_poc: hasPoc,
    epss,
    confidence: repo.confidence,
  });

  const rawTotal = C + A + R + V + E + Rz;
  const norm10 = Number((((rawTotal - 6) / 24) * 10).toFixed(1));
  const preExploitDeficit = (ssvc === "TRACK" || ssvc === "TRACK*") && ooda.status === "BEHIND" && ooda.rho <= 0.25 && A >= 4 && C >= 3;
  const mtOverlay = cvss.version === "numeric" ? `CBS:${cvss.base_score}/MT:${mt}` : `${cvss.raw}/MT:${mt}`;
  const carverVec = `CARVER-V:1.0/C:${C}/A:${A}/R:${R}/V:${V}/E:${E}/Rz:${Rz}/MT:${mt}`;

  return {
    schema_version: "carver-v/1.0-draft",
    tool: { name: "delta-t-edge", version: env.APP_VERSION || "0.3.0" },
    target_repo: repo.full_name,
    advisory: intel ? {
      cve_id: params.cve ? String(params.cve).toUpperCase() : null,
      ghsa_id: intel.advisory?.ghsa_id || null,
      in_kev: inKev,
      kev_ransomware: intel.kev?.ransomware_use || null,
      kev_due_date: intel.kev?.due_date || null,
      epss,
      epss_percentile: epssPct,
      summary: intel.advisory?.summary || intel.kev?.vulnerability_name || null,
    } : null,
    cwe: { id: cweId, name: cweProf.name, family: cweProf.family, hint: cweProf.hint },
    cvss: { version: cvss.version, base_score: cvss.base_score, raw: cvss.raw },
    mt_overlay: mtOverlay,
    mitigation_tempo: { score: mt, label: MT_LABELS[mt], tau_d_human: ooda.tau_d_human, action: cweProf.hint },
    delta_t: ooda,
    carver_v: {
      vector: carverVec,
      raw_total: rawTotal,
      normalized_10: norm10,
      axes: { C, A, R, V, E, Rz, MT: mt },
      gov_cisa_ssvc_decision: ssvc,
      ssvc_decision_tree: { exploitation: ssvcExp, automatable: ssvcAuto, technical_impact: ssvcTech, mission_wellbeing: ssvcMiss, decision: ssvc },
      pre_exploit_tempo_deficit: preExploitDeficit,
    },
  };
}

function recordTelemetry(ctx, env, source, res) {
  ctx.waitUntil((async () => {
    try {
      if (env.TELEMETRY && typeof env.TELEMETRY.writeDataPoint === "function") {
        env.TELEMETRY.writeDataPoint({
          blobs: [
            source,
            res.cwe.id,
            res.cvss.version,
            res.delta_t.status,
            res.carver_v.gov_cisa_ssvc_decision,
          ],
          doubles: [
            res.cvss.base_score,
            res.carver_v.raw_total,
            res.mitigation_tempo.score,
            res.delta_t.delta_t_minutes,
            res.delta_t.rho,
          ],
          indexes: [res.carver_v.gov_cisa_ssvc_decision],
        });
      }
      await env.DB.prepare(
        "INSERT INTO telemetry_events (event_source, cwe_id, cvss_version, mt_score, ooda_status, ssvc_decision, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
      ).bind(
        source,
        res.cwe.id,
        res.cvss.version,
        res.mitigation_tempo.score,
        res.delta_t.status,
        res.carver_v.gov_cisa_ssvc_decision,
        new Date().toISOString()
      ).run();
    } catch (err) {
      console.error(JSON.stringify({ message: "telemetry write failed", error: String(err) }));
    }
  })());
}

async function syncThreatFeedsToD1AndVault(env) {
  const now = new Date().toISOString();
  const kevResp = await fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", {
    headers: { "User-Agent": "delta-t-edge-cron/0.3.0" },
    signal: AbortSignal.timeout(15000),
  });
  if (!kevResp.ok) throw new Error(`CISA KEV fetch failed: HTTP ${kevResp.status}`);
  const kevJson = await kevResp.text();
  const kevData = JSON.parse(kevJson);
  const vulns = kevData?.vulnerabilities;
  if (!Array.isArray(vulns) || vulns.length === 0) {
    throw new Error("CISA KEV feed returned empty or malformed vulnerabilities list");
  }

  // Archive raw KEV snapshot directly into private R2 vault
  await env.VAULT_BUCKET.put("intel/latest/cisa-kev.json", kevJson, {
    httpMetadata: { contentType: "application/json" },
    customMetadata: { synced_at: now, count: String(vulns.length) },
  });

  // Batch upsert into D1 (chunks of 80 statements per D1 batch limit)
  const stmt = env.DB.prepare(
    "INSERT OR REPLACE INTO kev_catalog (cve_id, vendor, product, vulnerability_name, date_added, due_date, ransomware_use, notes, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
  );
  for (let i = 0; i < vulns.length; i += 80) {
    const chunk = vulns.slice(i, i + 80).map(v =>
      stmt.bind(
        String(v.cveID || "").toUpperCase(),
        String(v.vendorProject || ""),
        String(v.product || ""),
        String(v.vulnerabilityName || ""),
        String(v.dateAdded || ""),
        String(v.dueDate || ""),
        String(v.knownRansomwareCampaignUse || "Unknown"),
        String(v.notes || "").slice(0, 300),
        now
      )
    );
    if (chunk.length) await env.DB.batch(chunk);
  }

  // Batch-refresh EPSS across recent KEVs (Paid Workers tier: 10 batches x 100 CVEs = 1,000 KEVs/sync)
  const recentIds = vulns
    .slice()
    .sort((a, b) => String(b.dateAdded || "").localeCompare(String(a.dateAdded || "")))
    .slice(0, 1000)
    .map(v => String(v.cveID || "").toUpperCase())
    .filter(id => CVE_STRICT_RE.test(id));
  let epssFailedBatches = 0;
  for (let b = 0; b < recentIds.length; b += 100) {
    const slice = recentIds.slice(b, b + 100);
    try {
      const er = await fetch(`https://api.first.org/data/v1/epss?cve=${slice.join(",")}`, {
        headers: { "User-Agent": "delta-t-edge-cron/0.3.0" },
        signal: AbortSignal.timeout(15000),
      });
      if (!er.ok) {
        epssFailedBatches += 1;
        console.error(JSON.stringify({ message: "EPSS batch fetch failed", batch_index: b / 100, status: er.status }));
        continue;
      }
      const ed = await er.json();
      const estmt = env.DB.prepare(
        "INSERT OR REPLACE INTO epss_scores (cve_id, epss, percentile, score_date, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)"
      );
      const rows = (ed.data || []).map(r =>
        estmt.bind(String(r.cve).toUpperCase(), parseFloat(r.epss), parseFloat(r.percentile), String(r.date || ""), now)
      );
      for (let i = 0; i < rows.length; i += 80) {
        await env.DB.batch(rows.slice(i, i + 80));
      }
    } catch (err) {
      epssFailedBatches += 1;
      console.error(JSON.stringify({ message: "EPSS batch fetch error", batch_index: b / 100, error: String(err) }));
    }
  }
  console.log(JSON.stringify({ message: "threat feed sync completed", kev_upserted: vulns.length, epss_failed_batches: epssFailedBatches, synced_at: now }));
  return { kev_upserted: vulns.length, epss_failed_batches: epssFailedBatches, synced_at: now };
}

function renderSvgBadge(res) {
  const ssvc = res.carver_v.gov_cisa_ssvc_decision;
  const st = res.delta_t.status;
  const rightText = `${res.delta_t.delta_t_human} ${st} · SSVC ${ssvc} · MT:${res.mitigation_tempo.score}`;
  const rightEsc = escapeXml(rightText);
  const color = ssvc === "ACT" || st === "BEHIND" ? "#e05d44" : (ssvc === "ATTEND" || st === "CONTESTED" ? "#dfb317" : "#2ea043");
  const wLeft = 42;
  const wRight = Math.max(185, rightText.length * 6.8 + 18);
  const total = Math.round(wLeft + wRight);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${total}" height="20" role="img" aria-label="Δt: ${rightEsc}">
  <linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>
  <clipPath id="r"><rect width="${total}" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="${wLeft}" height="20" fill="#161b22"/>
    <rect x="${wLeft}" width="${wRight}" height="20" fill="${color}"/>
    <rect width="${total}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700">
    <text x="${wLeft / 2}" y="14">Δt</text>
    <text x="${wLeft + wRight / 2}" y="14">${rightEsc}</text>
  </g>
</svg>`;
}

function renderObservatoryHtml(origin) {
  const safeOrigin = escapeXml(origin);
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Δt (delta-t) 0.3.0 — Defender vs. Attacker Time Margin Observatory</title>
<style>
  :root {
    --bg: #0b0f17; --card: #111724; --border: #243047; --text: #e6edf3;
    --muted: #8b9bb4; --blue: #58a6ff; --green: #3fb950; --amber: #e3b341; --red: #ff6b6b;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: radial-gradient(circle at 15% 0%, #172033 0%, var(--bg) 60%); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; line-height: 1.5; padding: 28px 18px 60px; }
  .wrap { max-width: 1120px; margin: 0 auto; }
  .hero { text-align: center; margin-bottom: 26px; }
  pre.ascii { font-family: "SF Mono", Menlo, Monaco, monospace; color: var(--blue); font-size: 12px; line-height: 1.25; margin-bottom: 10px; font-weight: 700; }
  .tagline { color: #c9d1d9; font-size: 14.5px; max-width: 760px; margin: 6px auto 12px; }
  .pills { display: flex; flex-wrap: wrap; gap: 8px; justify-content: center; font-family: "SF Mono", Menlo, monospace; font-size: 11.5px; }
  .pill { background: rgba(88,166,255,0.12); border: 1px solid rgba(88,166,255,0.35); color: #a5d6ff; padding: 3px 10px; border-radius: 999px; }
  .grid { display: grid; grid-template-columns: 360px 1fr; gap: 18px; align-items: start; }
  @media (max-width: 860px) { .grid { grid-template-columns: 1fr; } }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px 20px; box-shadow: 0 16px 40px rgba(0,0,0,0.45); }
  h2 { font-size: 15px; text-transform: uppercase; letter-spacing: 0.6px; color: var(--blue); margin-bottom: 14px; font-family: "SF Mono", Menlo, monospace; }
  label { display: block; font-size: 12px; color: var(--muted); margin: 10px 0 4px; font-family: "SF Mono", Menlo, monospace; }
  input, select { width: 100%; background: #0b0f17; border: 1px solid #2b3854; color: var(--text); padding: 8px 10px; border-radius: 7px; font-family: "SF Mono", Menlo, monospace; font-size: 12.5px; }
  .presets { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
  .preset-btn { background: #192234; border: 1px solid #2d3b59; color: #b9c9e4; font-size: 11px; padding: 4px 8px; border-radius: 6px; cursor: pointer; font-family: "SF Mono", Menlo, monospace; }
  .preset-btn:hover { border-color: var(--blue); color: #fff; }
  button.primary { width: 100%; margin-top: 14px; background: #1f6feb; border: 1px solid #388bfd; color: #fff; font-weight: 700; padding: 10px; border-radius: 8px; cursor: pointer; font-size: 13.5px; }
  button.primary:hover { background: #388bfd; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 14px; }
  @media (max-width: 640px) { .kpis { grid-template-columns: repeat(2, 1fr); } }
  .kpi { background: #0b0f17; border: 1px solid #222d44; border-radius: 9px; padding: 10px 12px; }
  .kpi-lbl { font-size: 11px; color: var(--muted); font-family: "SF Mono", Menlo, monospace; }
  .kpi-val { font-size: 19px; font-weight: 800; font-family: "SF Mono", Menlo, monospace; margin-top: 2px; }
  .vec-box { background: #0b0f17; border: 1px solid #23304a; border-radius: 8px; padding: 10px 12px; font-family: "SF Mono", Menlo, monospace; font-size: 12px; color: #ffd580; margin-bottom: 12px; overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { text-align: left; padding: 7px 9px; border-bottom: 1px solid #1d263b; font-family: "SF Mono", Menlo, monospace; }
  th { color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; }
  .BEHIND, .ACT { color: var(--red); font-weight: 700; }
  .CONTESTED, .ATTEND { color: var(--amber); font-weight: 700; }
  .INSIDE, .TRACK { color: var(--green); font-weight: 700; }
  .section-gap { margin-top: 18px; }
  .tabs { display: flex; flex-wrap: wrap; gap: 7px; margin-bottom: 12px; }
  .tab-btn { background: #151d2e; border: 1px solid #2a3957; color: #c5d3e8; font-size: 11.5px; padding: 6px 11px; border-radius: 7px; cursor: pointer; font-family: "SF Mono", Menlo, monospace; }
  .tab-btn:hover { border-color: var(--blue); color: #fff; }
  .tab-btn.active { background: rgba(31,111,235,0.28); border-color: var(--blue); color: #fff; font-weight: 700; }
  .filter-bar { display: grid; grid-template-columns: 2fr 1fr 1fr 110px; gap: 10px; margin-bottom: 12px; }
  @media (max-width: 780px) { .filter-bar { grid-template-columns: 1fr 1fr; } }
  .badge-mini { display: inline-block; padding: 1px 6px; border-radius: 4px; font-size: 10px; font-weight: 700; background: #1d273b; color: #a5d6ff; border: 1px solid #2f4061; margin-right: 4px; }
  .badge-kev { background: rgba(255,107,107,0.16); color: #ff8e8e; border-color: rgba(255,107,107,0.45); }
  .pager { display: flex; justify-content: space-between; align-items: center; margin-top: 12px; font-family: "SF Mono", Menlo, monospace; font-size: 12px; color: var(--muted); }
  a { color: var(--blue); text-decoration: none; }
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <pre class="ascii">     /\\       _   
    /  \\    _| |_ 
   / /\\ \\  |_   _|
  / /__\\ \\   | |_ 
 /________\\   \\__|</pre>
    <div style="font-family:'SF Mono',Menlo,monospace;font-size:13px;font-weight:700;">Observe | Orient | Decide | Act — Δt = τ_A − τ_D</div>
    <p class="tagline">We are attempting to bridge the gap between two different types of assholes. Legacy triage and warfighter — powered at the edge by Cloudflare Workers, D1, private R2 Vault &amp; <a href="https://github.com/ThatRetiredDude/delta-t" target="_blank">ThatRetiredDude/delta-t</a> (Apache-2.0, "AS IS").</p>
    <div class="pills" id="health-pills">
      <span class="pill">Loading D1 KEV/EPSS &amp; 4,400-case benchmark status…</span>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <h2>Live Edge Triage</h2>
      <div class="presets">
        <button class="preset-btn" onclick="setPreset('vercel/next.js','CVE-2025-29927','','internet','prod')">Next.js CVE-2025-29927</button>
        <button class="preset-btn" onclick="setPreset('tukaani-project/xz','CVE-2024-3094','','internet','hvasset')">XZ Backdoor CVE-2024-3094</button>
        <button class="preset-btn" onclick="setPreset('psf/requests','CVE-2023-32681','','internet','prod')">Requests CVE-2023-32681</button>
        <button class="preset-btn" onclick="setPreset('pallets/flask','CVE-2023-30861','','internal','prod')">Flask CVE-2023-30861</button>
        <button class="preset-btn" onclick="setPreset('expressjs/express','','P2','internet','hvasset')">Bugcrowd VRT P2 (HVA)</button>
      </div>
      <label>Target GitHub Repo (owner/repo)</label>
      <input id="f-repo" value="vercel/next.js">
      <label>CVE ID (queries D1 KEV + EPSS in &lt;5ms)</label>
      <input id="f-cve" value="CVE-2025-29927" placeholder="e.g. CVE-2025-29927">
      <label>Or Bugcrowd VRT Tier (optional)</label>
      <select id="f-vrt">
        <option value="">— None (use CVE / CVSS) —</option>
        <option value="P1">P1 — Critical</option>
        <option value="P2">P2 — High</option>
        <option value="P3">P3 — Medium</option>
        <option value="P4">P4 — Low</option>
        <option value="P5">P5 — Informational</option>
      </select>
      <label>Optional CVSS v3.1 / v4.0 / Numeric CBS Override</label>
      <input id="f-cvss" placeholder="Auto-filled from D1 / GHSA">
      <label>Network Exposure</label>
      <select id="f-exp">
        <option value="internet" selected>internet</option>
        <option value="auth-internet">auth-internet</option>
        <option value="internal">internal</option>
        <option value="airgapped">airgapped</option>
      </select>
      <label>Mission Tier</label>
      <select id="f-tier">
        <option value="hvasset">hvasset (Federal HVA / FISMA High)</option>
        <option value="prod" selected>prod</option>
        <option value="internal">internal</option>
        <option value="sandbox">sandbox</option>
      </select>
      <button class="primary" onclick="runAssess()">Compute Δt &amp; CISA SSVC</button>
      <div style="margin-top:12px;font-size:11px;color:var(--muted);font-family:'SF Mono',Menlo,monospace;">
        CLI Fast D1 Mirror:<br>
        <code style="color:#a5d6ff;">delta-t assess --repo . --cve CVE-2024-3094 --intel-mirror ${safeOrigin}</code>
      </div>
    </div>

    <div>
      <div class="card" id="result-card">
        <h2>Operational Tempo Scorecard</h2>
        <div id="res-body" style="color:var(--muted);font-family:'SF Mono',Menlo,monospace;font-size:13px;">Running initial edge assessment…</div>
      </div>

      <div class="card section-gap">
        <h2>2017–2026 Full Census (451,790 Evaluations) &amp; Stratified Splits (D1 Verified)</h2>
        <table id="bench-tbl">
          <thead><tr><th>Split</th><th>Evaluations</th><th>CISA KEV Recall</th><th>CVSS≥9 Recall</th><th>Noise Compression</th><th>v3.1↔v4.0 Parity</th><th>VRT Spearman</th></tr></thead>
          <tbody><tr><td colspan="7" style="color:var(--muted);">Loading from D1…</td></tr></tbody>
        </table>
      </div>

      <div class="card section-gap">
        <h2>Recent Active CISA KEV Catalog (D1 Mirror)</h2>
        <table id="kev-tbl">
          <thead><tr><th>CVE</th><th>Vendor / Product</th><th>Added</th><th>Ransomware</th><th>EPSS</th><th>Try</th></tr></thead>
          <tbody><tr><td colspan="6" style="color:var(--muted);">Loading from D1…</td></tr></tbody>
        </table>
      </div>
    </div>
  </div>

  <div class="card section-gap" id="ledger-card">
    <div style="display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
      <h2 style="margin-bottom:0;">All-Time Historical Findings Ledger (1999–2026 · 428,094 CVEs &amp; VRTs Scored)</h2>
      <div id="ledger-meta" style="font-family:'SF Mono',Menlo,monospace;font-size:11.5px;color:var(--muted);">Dual-Posture Reference Ledger (856,188 pre-computed assessments)</div>
    </div>
    <p style="font-size:12.5px;color:var(--muted);margin-bottom:12px;">
      Every non-rejected CVE from 1999 to 2026 (CVSS v4.0, v3.1, v3.0, and 1999–2016 CVSS v2.0 via honest numeric <code>CBS</code>) plus all 254 official Bugcrowd VRT classes — comparing <strong>Legacy CVSS</strong> against <strong>Δt Standard Prod (<code>MT:4</code>)</strong> and <strong>Federal HVA / Legacy Monolith (<code>MT:2</code>)</strong>.
    </p>
    <div class="tabs" id="ledger-tabs">
      <button class="tab-btn active" data-tag="infamy" onclick="setLedgerTab('infamy', this)">🏛️ Hall of Infamy (43)</button>
      <button class="tab-btn" data-tag="silent_killer" onclick="setLedgerTab('silent_killer', this)">🗡️ Silent Killers: CVSS &lt; 7 → ACT/ATTEND (551)</button>
      <button class="tab-btn" data-tag="paper_tiger" onclick="setLedgerTab('paper_tiger', this)">🐅 Paper Tigers: CVSS ≥ 9 → TRACK (8,146)</button>
      <button class="tab-btn" data-tag="kev_ransomware" onclick="setLedgerTab('kev_ransomware', this)">💀 Ransomware KEVs</button>
      <button class="tab-btn" data-tag="vrt" onclick="setLedgerTab('vrt', this)">🎯 Bugcrowd VRT (254)</button>
      <button class="tab-btn" data-tag="" onclick="setLedgerTab('', this)">📜 All History 1999–2026 (428k)</button>
    </div>
    <div class="filter-bar">
      <input id="l-q" placeholder="Search 428,094 findings: CVE-2014-0160, Heartbleed, Log4Shell, MOVEit, Fortinet, IDOR, CWE-89…" oninput="debounceLedger()">
      <select id="l-fam" onchange="resetAndSearchLedger()">
        <option value="">All Scoring Families</option>
        <option value="cvss_40">CVSS v4.0 (61,228)</option>
        <option value="cvss_31">CVSS v3.1 (251,550)</option>
        <option value="cvss_30">CVSS v3.0 (43,084)</option>
        <option value="cbs_v2">1999–2016 CVSS v2 → CBS (71,978)</option>
        <option value="bugcrowd_vrt">Bugcrowd Official VRT (254)</option>
      </select>
      <select id="l-ssvc" onchange="resetAndSearchLedger()">
        <option value="">All Prod SSVC Verdicts</option>
        <option value="ACT">SSVC: ACT (2,134)</option>
        <option value="ATTEND">SSVC: ATTEND (1,553)</option>
        <option value="TRACK*">SSVC: TRACK* (41,432)</option>
        <option value="TRACK">SSVC: TRACK (382,975)</option>
      </select>
      <input id="l-year" placeholder="Year (e.g. 2014)" oninput="debounceLedger()">
    </div>
    <div style="overflow-x:auto;">
      <table id="ledger-tbl">
        <thead>
          <tr>
            <th>Finding &amp; Context</th>
            <th>Legacy Triage (CVSS / EPSS)</th>
            <th>Δt Prod Service (MT:4)</th>
            <th>Δt Legacy / HVA (MT:2)</th>
            <th>Live Repo</th>
          </tr>
        </thead>
        <tbody><tr><td colspan="5" style="color:var(--muted);">Loading historical ledger from D1…</td></tr></tbody>
      </table>
    </div>
    <div class="pager">
      <div id="l-page-info">—</div>
      <div style="display:flex;gap:8px;">
        <button class="preset-btn" id="l-prev" onclick="pageLedger(-1)">← Prev</button>
        <button class="preset-btn" id="l-next" onclick="pageLedger(1)">Next →</button>
      </div>
    </div>
  </div>
</div>
<script>
function escHtml(s) {
  return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}
function setPreset(repo, cve, vrt, exp, tier) {
  document.getElementById('f-repo').value = repo;
  document.getElementById('f-cve').value = cve;
  document.getElementById('f-vrt').value = vrt;
  document.getElementById('f-cvss').value = '';
  document.getElementById('f-exp').value = exp;
  document.getElementById('f-tier').value = tier;
  runAssess();
}
async function runAssess() {
  const repo = document.getElementById('f-repo').value.trim();
  const cve = document.getElementById('f-cve').value.trim();
  const vrt = document.getElementById('f-vrt').value;
  const cvss = document.getElementById('f-cvss').value.trim();
  const exposure = document.getElementById('f-exp').value;
  const mission_tier = document.getElementById('f-tier').value;
  const el = document.getElementById('res-body');
  el.textContent = 'Evaluating Δt = τ_A − τ_D on Cloudflare Edge…';
  const qs = new URLSearchParams({ repo, exposure, mission_tier });
  if (cve) qs.set('cve', cve);
  if (vrt) qs.set('vrt', vrt);
  if (cvss) qs.set('cvss', cvss);
  const r = await fetch('/api/v1/assess?' + qs.toString());
  const d = await r.json();
  if (!r.ok) { el.textContent = 'Error: ' + (d.error || r.status); return; }
  const dt = d.delta_t, cv = d.carver_v;
  const surv = dt.survival
    ? \`\${(dt.survival.p_breach_14d_unmitigated*100).toFixed(1)}% → \${(dt.survival.p_breach_14d_guarded*100).toFixed(1)}% (-\${(dt.survival.relative_14d_risk_reduction*100).toFixed(1)}% risk)\`
    : 'N/A (no EPSS)';
  const safeRepoParts = String(d.target_repo || '').split('/').filter(Boolean).map(encodeURIComponent).join('/');
  const safeCveSeg = encodeURIComponent(cve);
  const badgeUrl = (cve && safeRepoParts.includes('/')) ? \`\${location.origin}/badge/\${safeRepoParts}/\${safeCveSeg}.svg\` : '';
  const safeBadgeUrl = escHtml(badgeUrl);
  el.innerHTML = \`
    <div class="kpis">
      <div class="kpi"><div class="kpi-lbl">Clock Margin (Δt)</div><div class="kpi-val \${escHtml(dt.status)}">\${escHtml(dt.delta_t_human)}</div><div style="font-size:10.5px;color:var(--muted);">\${escHtml(dt.delta_t_ci_human)}</div></div>
      <div class="kpi"><div class="kpi-lbl">OODA Ratio (ρ)</div><div class="kpi-val \${escHtml(dt.status)}">\${Number(dt.rho).toFixed(2)}x \${escHtml(dt.status)}</div><div style="font-size:10.5px;color:var(--muted);">τ_A=\${escHtml(dt.tau_a_human)} vs τ_D=\${escHtml(dt.tau_d_human)}</div></div>
      <div class="kpi"><div class="kpi-lbl">CISA SSVC</div><div class="kpi-val \${escHtml(cv.gov_cisa_ssvc_decision)}">\${escHtml(cv.gov_cisa_ssvc_decision)}\${cv.pre_exploit_tempo_deficit ? ' ⚠️' : ''}</div><div style="font-size:10.5px;color:var(--muted);">CARVER-V \${Number(cv.raw_total)}/30</div></div>
      <div class="kpi"><div class="kpi-lbl">Mitigation Tempo</div><div class="kpi-val" style="color:#79c0ff;">MT:\${Number(d.mitigation_tempo.score)}/5</div><div style="font-size:10.5px;color:var(--muted);">CVSS \${Number(d.cvss.base_score)}</div></div>
    </div>
    <div class="vec-box">
      <div><strong>CARVER-V:</strong> \${escHtml(cv.vector)}</div>
      <div><strong>MT Overlay:</strong> \${escHtml(d.mt_overlay)}</div>
      <div><strong>14d Survival (η=80%):</strong> \${escHtml(surv)}</div>
      <div><strong>80% Action Now:</strong> <span style="color:#e6edf3;">\${escHtml(d.cwe.id)} — \${escHtml(d.mitigation_tempo.action)}</span></div>
      \${badgeUrl ? \`<div style="margin-top:8px;"><img src="\${safeBadgeUrl}" alt="badge"> <code style="color:#8b9bb4;font-size:11px;">![](\${safeBadgeUrl})</code></div>\` : ''}
    </div>
  \`;
}
async function loadDashboard() {
  const [h, b, k] = await Promise.all([
    fetch('/api/v1/health').then(r => r.json()),
    fetch('/api/v1/benchmarks').then(r => r.json()),
    fetch('/api/v1/kev/recent').then(r => r.json()),
  ]);
  document.getElementById('health-pills').innerHTML = \`
    <span class="pill">All-Time Ledger (1999–2026): \${escHtml((h.d1.ledger_count || 428094).toLocaleString())} scored</span>
    <span class="pill">D1 KEVs: \${escHtml(h.d1.kev_count.toLocaleString())}</span>
    <span class="pill">D1 Advisories: \${escHtml(h.d1.advisories_count.toLocaleString())}</span>
    <span class="pill">Private R2 Vault: \${escHtml(h.r2.vault_bucket)} (\${h.r2.public_access ? 'PUBLIC' : 'LOCKED / KEY-GATED'})</span>
  \`;
  if (b.runs?.length) {
    document.querySelector('#bench-tbl tbody').innerHTML = b.runs.map(r => \`
      <tr>
        <td><strong>\${escHtml(r.split_name)}</strong></td>
        <td>\${escHtml(Number(r.total_cases).toLocaleString())}</td>
        <td class="INSIDE">\${escHtml(r.kev_recall_pct)}%</td>
        <td class="BEHIND">\${escHtml(r.cvss9_recall_pct ?? '37.1')}%</td>
        <td class="INSIDE">\${escHtml(r.noise_compression_pct)}%</td>
        <td>\${escHtml(r.v31_v40_parity_pct)}%</td>
        <td>\${escHtml(Number(r.vrt_spearman).toFixed(4))}</td>
      </tr>\`).join('');
  }
  if (k.items?.length) {
    const kevTbody = document.querySelector('#kev-tbl tbody');
    kevTbody.innerHTML = k.items.map(x => \`
      <tr>
        <td><strong>\${escHtml(x.cve_id)}</strong></td>
        <td>\${escHtml(x.vendor)} · \${escHtml(x.product)}</td>
        <td>\${escHtml(x.date_added)}</td>
        <td class="\${x.ransomware_use === 'Known' ? 'ACT' : ''}">\${escHtml(x.ransomware_use)}</td>
        <td>\${x.epss !== null && x.epss !== undefined ? escHtml((Number(x.epss)*100).toFixed(1)+'%') : '—'}</td>
        <td><button class="preset-btn kev-score-btn" data-cve="\${escHtml(x.cve_id)}">Score</button></td>
      </tr>\`).join('');
  }
}
document.addEventListener('click', (ev) => {
  const btn = ev.target && ev.target.closest ? ev.target.closest('.kev-score-btn') : null;
  if (btn && btn.dataset.cve) {
    setPreset('vercel/next.js', btn.dataset.cve, '', 'internet', 'prod');
  }
});
loadDashboard();
runAssess();

let ledgerTag = 'infamy';
let ledgerOffset = 0;
const ledgerLimit = 25;
let ledgerTimer = null;
function setLedgerTab(tag, btn) {
  ledgerTag = tag;
  ledgerOffset = 0;
  document.querySelectorAll('#ledger-tabs .tab-btn').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  searchLedger();
}
function debounceLedger() {
  clearTimeout(ledgerTimer);
  ledgerTimer = setTimeout(() => {
    if (document.getElementById('l-q').value.trim() && ledgerTag === 'infamy') {
      ledgerTag = '';
      document.querySelectorAll('#ledger-tabs .tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tag === ''));
    }
    ledgerOffset = 0;
    searchLedger();
  }, 220);
}
function resetAndSearchLedger() { ledgerOffset = 0; searchLedger(); }
function pageLedger(dir) {
  ledgerOffset = Math.max(0, ledgerOffset + dir * ledgerLimit);
  searchLedger();
}
function loadFromLedger(entryId, cvssVec, cwe) {
  if (entryId.startsWith('CVE-')) {
    document.getElementById('f-cve').value = entryId;
    document.getElementById('f-vrt').value = '';
    document.getElementById('f-cvss').value = cvssVec.startsWith('CBS:') ? cvssVec.slice(4) : '';
  } else {
    document.getElementById('f-cve').value = '';
    document.getElementById('f-vrt').value = '';
    document.getElementById('f-cvss').value = cvssVec.startsWith('CBS:') ? cvssVec.slice(4) : cvssVec;
  }
  window.scrollTo({ top: 0, behavior: 'smooth' });
  runAssess();
}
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
  document.getElementById('ledger-meta').textContent = \`Matched \${(d.total ?? items.length).toLocaleString()} historical findings (\${ms}ms edge RTT · D1 SQL \${d.sql_ms ?? '<5'}ms)\`;
  document.getElementById('l-page-info').textContent = items.length
    ? \`Showing \${ledgerOffset + 1}–\${ledgerOffset + items.length} of \${(d.total ?? items.length).toLocaleString()}\`
    : '0 matches';
  document.getElementById('l-prev').disabled = ledgerOffset === 0;
  document.getElementById('l-next').disabled = items.length < ledgerLimit;
  if (!items.length) {
    tbody.innerHTML = '<tr><td colspan="5" style="color:var(--muted);">No historical findings matched those filters. Try clearing tabs or searching another CVE / keyword.</td></tr>';
    return;
  }
  tbody.innerHTML = items.map(x => {
    const cvssCls = x.cvss_base >= 9.0 ? 'BEHIND' : (x.cvss_base >= 7.0 ? 'CONTESTED' : '');
    const kevBadge = x.ransomware ? '<span class="badge-mini badge-kev">RANSOMWARE KEV</span>' : (x.in_kev ? '<span class="badge-mini badge-kev">CISA KEV</span>' : '');
    return \`<tr>
      <td style="max-width:370px;">
        <div><strong>\${escHtml(x.entry_id)}</strong> <span class="badge-mini">\${escHtml(x.cvss_version)}</span><span class="badge-mini">\${escHtml(x.cwe)}</span>\${kevBadge}</div>
        <div style="color:#d2dff0;font-family:-apple-system,BlinkMacSystemFont,sans-serif;font-size:12px;margin-top:2px;">\${escHtml(x.title)}</div>
      </td>
      <td>
        <div>CVSS <span class="\${cvssCls}">\${Number(x.cvss_base).toFixed(1)}</span></div>
        <div style="font-size:11px;color:var(--muted);">EPSS \${(Number(x.epss)*100).toFixed(2)}% · \${x.year}</div>
      </td>
      <td>
        <div><span class="\${x.ssvc_prod}">\${escHtml(x.ssvc_prod)}</span> · <span class="\${x.ooda_prod}">\${escHtml(x.dt_prod_human)} \${escHtml(x.ooda_prod)}</span></div>
        <div style="font-size:10.5px;color:var(--muted);">CARVER \${x.carver_prod}/30 (\${escHtml(x.vector_prod)})</div>
      </td>
      <td>
        <div><span class="\${x.ssvc_hva}">\${escHtml(x.ssvc_hva)}</span> · <span class="\${x.ooda_hva}">\${escHtml(x.dt_hva_human)} \${escHtml(x.ooda_hva)}</span></div>
        <div style="font-size:10.5px;color:var(--muted);">CARVER \${x.carver_hva}/30 (HVA MT:2)</div>
      </td>
      <td><button class="preset-btn" data-eid="\${escHtml(x.entry_id)}" data-vec="\${escHtml(x.cvss_vector)}" data-cwe="\${escHtml(x.cwe)}" onclick="loadFromLedger(this.dataset.eid,this.dataset.vec,this.dataset.cwe)">Re-Score ↑</button></td>
    </tr>\`;
  }).join('');
}
searchLedger();
</script>
</body>
</html>`;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.hostname.toLowerCase() === "www.deltat.dev") {
      const target = `https://deltat.dev${url.pathname}${url.search}`;
      return new Response(null, {
        status: 301,
        headers: {
          Location: target,
          "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
          "Cache-Control": "public, max-age=3600",
        },
      });
    }
    const path = url.pathname;
    const isPrivilegedRoute = path === "/api/v1/vault" || path.startsWith("/api/v1/vault/") || path.startsWith("/api/v1/admin/");
    const hstsHeader = url.protocol === "https:" ? { "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload" } : {};
    const baseSecHeaders = {
      ...hstsHeader,
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    };
    const publicCors = {
      ...baseSecHeaders,
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
    };
    const privateHeaders = {
      ...baseSecHeaders,
      "Cache-Control": "no-store",
    };

    if (request.method === "OPTIONS") {
      if (isPrivilegedRoute) {
        return new Response(null, { status: 204, headers: privateHeaders });
      }
      return new Response(null, { status: 204, headers: publicCors });
    }

    try {
      // 1. Observatory Web UI
      if (path === "/" && request.method === "GET") {
        return new Response(renderObservatoryHtml(url.origin), {
          headers: {
            ...hstsHeader,
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "public, max-age=60",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
            "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
          },
        });
      }

      // 2. Health & D1 / Private R2 Vault status
      if (path === "/api/v1/health" && request.method === "GET") {
        const [kevC, epssC, advC, benchC, ledC] = await Promise.all([
          env.DB.prepare("SELECT COUNT(*) AS c FROM kev_catalog").first(),
          env.DB.prepare("SELECT COUNT(*) AS c FROM epss_scores").first(),
          env.DB.prepare("SELECT COUNT(*) AS c FROM advisories").first(),
          env.DB.prepare("SELECT COUNT(*) AS c FROM benchmark_runs").first(),
          env.DB.prepare("SELECT MAX(rowid) AS c FROM historical_ledger").first().catch(() => ({ c: 0 })),
        ]);
        return Response.json({
          ok: true,
          service: "delta-t-edge",
          version: env.APP_VERSION || "0.3.0",
          d1: {
            ledger_count: ledC?.c ?? 0,
            kev_count: kevC?.c ?? 0,
            epss_count: epssC?.c ?? 0,
            advisories_count: advC?.c ?? 0,
            benchmark_runs_count: benchC?.c ?? 0,
          },
          r2: {
            vault_bucket: "delta-t-vault",
            public_access: false,
            auth_scheme: "Bearer VAULT_ACCESS_KEY (SHA-256 timingSafeEqual)",
          },
        }, { headers: publicCors });
      }

      // 3. Fast Edge Assessment API (GET or POST)
      if (path === "/api/v1/assess" && (request.method === "GET" || request.method === "POST")) {
        let params;
        if (request.method === "POST") {
          const parsedBody = await readJsonObject(request, 65536);
          if (!parsedBody.ok) {
            return Response.json({ error: parsedBody.error }, { status: parsedBody.status, headers: publicCors });
          }
          params = parsedBody.data;
        } else {
          params = Object.fromEntries(url.searchParams.entries());
        }
        let res;
        try {
          res = await runEdgeAssessment(params, env);
        } catch (valErr) {
          return Response.json({ error: valErr instanceof Error ? valErr.message : "Invalid assessment input" }, { status: 400, headers: publicCors });
        }
        recordTelemetry(ctx, env, "edge_assess", res);
        return Response.json(res, { headers: publicCors });
      }

      // 4. Dynamic SVG Shield Badge (/badge/:owner/:repo/:cve.svg)
      const badgeMatch = path.match(/^\/badge\/([^/]+)\/([^/]+)\/([^/]+)\.svg$/);
      if (badgeMatch && request.method === "GET") {
        const decOwner = safeDecodeParam(badgeMatch[1]);
        const decRepo = safeDecodeParam(badgeMatch[2]);
        const decCve = safeDecodeParam(badgeMatch[3]);
        if (!decOwner.ok || !decRepo.ok || !decCve.ok) {
          return Response.json({ error: "Malformed URL encoding in badge path" }, { status: 400, headers: publicCors });
        }
        const slug = parseGithubSlug(`${decOwner.value}/${decRepo.value}`);
        const parsedId = normalizeCveOrGhsa(decCve.value);
        if (!slug || !parsedId) {
          return Response.json({ error: "Invalid repository slug or CVE/GHSA identifier" }, { status: 400, headers: publicCors });
        }
        const res = await runEdgeAssessment({
          repo: slug.slug,
          cve: parsedId.id,
          exposure: url.searchParams.get("exposure") || "internet",
          mission_tier: url.searchParams.get("mission_tier") || "prod",
        }, env);
        return new Response(renderSvgBadge(res), {
          headers: {
            "Content-Type": "image/svg+xml; charset=utf-8",
            "Cache-Control": "public, max-age=300",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            ...publicCors,
          },
        });
      }

      // 5. D1 Threat-Intel Mirror API for `--intel-mirror` CLI acceleration
      if (path === "/api/v1/intel/batch" && request.method === "POST") {
        const parsedBody = await readJsonObject(request, 65536);
        if (!parsedBody.ok) {
          return Response.json({ error: parsedBody.error }, { status: parsedBody.status, headers: publicCors });
        }
        const body = parsedBody.data;
        const rawList = Array.isArray(body.cves) ? body.cves : [];
        const seen = new Set();
        const ids = [];
        for (const item of rawList) {
          const norm = normalizeCveOrGhsa(item);
          if (norm && norm.kind === "cve" && !seen.has(norm.id)) {
            seen.add(norm.id);
            ids.push(norm.id);
            if (ids.length >= 200) break;
          }
        }
        if (!ids.length) return Response.json({ source: "delta-t-d1-mirror", count: 0, items: {} }, { headers: publicCors });
        const items = {};
        for (const id of ids) items[id] = { kev: null, epss: null, advisory: null };
        // Chunk into <=80 bind params per query to stay strictly under D1's 100-bind limit
        for (let i = 0; i < ids.length; i += 80) {
          const chunk = ids.slice(i, i + 80);
          const placeholders = chunk.map((_, idx) => `?${idx + 1}`).join(",");
          const [kevRows, epssRows, advRows] = await Promise.all([
            env.DB.prepare(`SELECT * FROM kev_catalog WHERE cve_id IN (${placeholders})`).bind(...chunk).all(),
            env.DB.prepare(`SELECT * FROM epss_scores WHERE cve_id IN (${placeholders})`).bind(...chunk).all(),
            env.DB.prepare(`SELECT * FROM advisories WHERE cve_id IN (${placeholders})`).bind(...chunk).all(),
          ]);
          for (const r of kevRows.results || []) if (items[r.cve_id]) items[r.cve_id].kev = r;
          for (const r of epssRows.results || []) if (items[r.cve_id]) items[r.cve_id].epss = r;
          for (const r of advRows.results || []) if (r.cve_id && items[r.cve_id]) items[r.cve_id].advisory = r;
        }
        return Response.json({ source: "delta-t-d1-mirror", count: ids.length, items }, { headers: publicCors });
      }

      const intelMatch = path.match(/^\/api\/v1\/intel\/([^/]+)$/);
      if (intelMatch && request.method === "GET") {
        const dec = safeDecodeParam(intelMatch[1]);
        if (!dec.ok) {
          return Response.json({ error: "Malformed URL encoding in identifier" }, { status: 400, headers: publicCors });
        }
        const parsedId = normalizeCveOrGhsa(dec.value);
        if (!parsedId) {
          return Response.json({ error: "Invalid CVE or GHSA identifier format" }, { status: 400, headers: publicCors });
        }
        const data = await lookupIntelD1(parsedId.id, env);
        return Response.json({ source: "delta-t-d1-mirror", ...data }, { headers: publicCors });
      }

      // 6. Recent KEVs & Verified 4,400-Case Benchmark Feeds
      if (path === "/api/v1/kev/recent" && request.method === "GET") {
        const rows = await env.DB.prepare(
          "SELECT k.cve_id, k.vendor, k.product, k.vulnerability_name, k.date_added, k.due_date, k.ransomware_use, e.epss, e.percentile FROM kev_catalog k LEFT JOIN epss_scores e ON k.cve_id = e.cve_id ORDER BY k.date_added DESC LIMIT 12"
        ).all();
        return Response.json({ items: rows.results || [] }, { headers: publicCors });
      }

      if (path === "/api/v1/benchmarks" && request.method === "GET") {
        const rows = await env.DB.prepare(
          "SELECT run_id, version, split_name, total_cases, kev_recall_pct, noise_compression_pct, v31_v40_parity_pct, vrt_spearman, summary_json, created_at FROM benchmark_runs ORDER BY total_cases ASC"
        ).all();
        const runs = (rows.results || []).map(r => {
          let cvss9 = null;
          try { cvss9 = JSON.parse(r.summary_json)?.kev_evaluation?.raw_cvss_ge_9_recall ?? null; } catch (_) {}
          return { ...r, cvss9_recall_pct: cvss9, summary_json: undefined };
        });
        return Response.json({ runs }, { headers: publicCors });
      }

      // 6b. All-Time Historical Findings Search API (1999–2026, 428,094 CVEs & VRTs via B-Tree + FTS5)
      if (path === "/api/v1/ledger/search" && request.method === "GET") {
        const qRaw = (url.searchParams.get("q") || "").trim().slice(0, 128);
        const tag = (url.searchParams.get("tag") || "").trim();
        const family = (url.searchParams.get("family") || "").trim();
        const ssvc = (url.searchParams.get("ssvc") || "").trim();
        const yearRaw = (url.searchParams.get("year") || "").trim();
        const limit = Math.max(1, Math.min(100, parseInt(url.searchParams.get("limit") || "25", 10) || 25));
        const offset = Math.max(0, Math.min(10000, parseInt(url.searchParams.get("offset") || "0", 10) || 0));

        const where = [];
        const binds = [];
        let joinFts = false;

        if (qRaw) {
          if (/^(CVE-\d{4}-[\d]*|GHSA-[0-9a-z-]*|VRT:[A-Za-z0-9_.:-]*)$/i.test(qRaw)) {
            const up = qRaw.startsWith("VRT:") ? qRaw : qRaw.toUpperCase();
            if (/^CVE-\d{4}-\d{4,}$/i.test(qRaw)) {
              binds.push(up);
              where.push(`l.entry_id = ?${binds.length}`);
            } else {
              binds.push(`${escapeLike(up)}%`);
              where.push(`l.entry_id LIKE ?${binds.length} ESCAPE '\\'`);
            }
          } else if (/^CWE-\d+$/i.test(qRaw)) {
            binds.push(qRaw.toUpperCase());
            where.push(`l.cwe = ?${binds.length}`);
          } else {
            const tokens = qRaw.replace(/[^A-Za-z0-9_.-]+/g, " ").trim().split(/\s+/).filter(Boolean).slice(0, 6);
            if (tokens.length) {
              joinFts = true;
              const ftsExpr = tokens.map(t => `"${t.replace(/"/g, "")}"*`).join(" AND ");
              binds.push(ftsExpr);
              where.push(`historical_fts MATCH ?${binds.length}`);
            }
          }
        }
        if (tag === "kev_ransomware") {
          where.push("l.ransomware = 1");
        } else if (tag === "kev") {
          where.push("l.in_kev = 1");
        } else if (tag) {
          binds.push(tag);
          where.push(`l.ledger_tag = ?${binds.length}`);
        }
        if (family) {
          binds.push(family);
          where.push(`l.family = ?${binds.length}`);
        }
        if (ssvc) {
          binds.push(ssvc);
          where.push(`l.ssvc_prod = ?${binds.length}`);
        }
        if (/^\d{4}$/.test(yearRaw)) {
          binds.push(parseInt(yearRaw, 10));
          where.push(`l.year = ?${binds.length}`);
        }

        const fromClause = joinFts
          ? "FROM historical_fts f JOIN historical_ledger l ON l.rowid = f.rowid"
          : "FROM historical_ledger l";
        const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";
        const orderSql = tag === "paper_tiger"
          ? "ORDER BY l.cvss_base DESC, l.epss ASC, l.year DESC"
          : (tag === "infamy"
            ? "ORDER BY l.year DESC, l.carver_prod DESC"
            : (joinFts ? "ORDER BY l.in_kev DESC, l.carver_prod DESC, l.year DESC" : "ORDER BY l.carver_prod DESC, l.epss DESC, l.year DESC"));

        const countPromise = (!whereSql && !joinFts)
          ? env.DB.prepare("SELECT MAX(rowid) AS total FROM historical_ledger").first()
          : env.DB.prepare(`SELECT COUNT(*) AS total ${fromClause} ${whereSql}`).bind(...binds).first();

        const listBinds = [...binds, limit, offset];
        const listSql = `SELECT l.entry_id, l.year, l.family, l.cwe, l.cvss_version, l.cvss_base, l.cvss_vector, l.epss, l.in_kev, l.ransomware, l.carver_prod, l.vector_prod, l.ssvc_prod, l.ooda_prod, l.dt_prod_human, l.rho_prod, l.carver_hva, l.ssvc_hva, l.ooda_hva, l.dt_hva_human, l.ledger_tag, l.title, l.summary ${fromClause} ${whereSql} ${orderSql} LIMIT ?${binds.length + 1} OFFSET ?${binds.length + 2}`;

        const [cntRow, listRes] = await Promise.all([
          countPromise,
          env.DB.prepare(listSql).bind(...listBinds).all(),
        ]);
        return Response.json({
          total: cntRow?.total ?? 0,
          limit,
          offset,
          sql_ms: Math.round((listRes.meta?.duration ?? 0) * 10) / 10,
          items: listRes.results || [],
        }, { headers: publicCors });
      }

      const ledgerItemMatch = path.match(/^\/api\/v1\/ledger\/([^/]+)$/);
      if (ledgerItemMatch && request.method === "GET") {
        const dec = safeDecodeParam(ledgerItemMatch[1]);
        if (!dec.ok) {
          return Response.json({ error: "Malformed URL encoding in ledger entry ID" }, { status: 400, headers: publicCors });
        }
        const rawId = dec.value;
        const key = rawId.startsWith("VRT:") ? rawId : rawId.toUpperCase();
        const row = await env.DB.prepare("SELECT * FROM historical_ledger WHERE entry_id = ?1").bind(key).first();
        if (!row) return Response.json({ error: "Not found in historical ledger" }, { status: 404, headers: publicCors });
        return Response.json(row, { headers: publicCors });
      }

      // 7. Opt-In Anonymous CLI Telemetry Endpoint
      if (path === "/api/v1/telemetry" && request.method === "POST") {
        const parsedBody = await readJsonObject(request, TELEMETRY_MAX_BODY_BYTES);
        if (!parsedBody.ok) {
          return Response.json({ error: parsedBody.error }, { status: parsedBody.status, headers: publicCors });
        }
        const ev = parsedBody.data;
        const cweRaw = ev.cwe_id === undefined || ev.cwe_id === null ? "CWE-UNKNOWN" : String(ev.cwe_id).trim().toUpperCase();
        if (cweRaw !== "CWE-UNKNOWN" && !CWE_STRICT_RE.test(cweRaw)) {
          return Response.json({ error: "Invalid cwe_id" }, { status: 400, headers: publicCors });
        }
        const cvssVer = ev.cvss_version === undefined || ev.cvss_version === null ? "3.1" : String(ev.cvss_version).trim();
        if (!ALLOWED_CVSS_VERSIONS.has(cvssVer)) {
          return Response.json({ error: "Invalid cvss_version" }, { status: 400, headers: publicCors });
        }
        const oodaStatus = ev.ooda_status === undefined || ev.ooda_status === null ? "CONTESTED" : String(ev.ooda_status).trim().toUpperCase();
        if (!ALLOWED_OODA_STATUSES.has(oodaStatus)) {
          return Response.json({ error: "Invalid ooda_status" }, { status: 400, headers: publicCors });
        }
        const ssvcDecision = ev.ssvc_decision === undefined || ev.ssvc_decision === null ? "TRACK" : String(ev.ssvc_decision).trim().toUpperCase();
        if (!ALLOWED_SSVC_DECISIONS.has(ssvcDecision)) {
          return Response.json({ error: "Invalid ssvc_decision" }, { status: 400, headers: publicCors });
        }
        const mtNum = ev.mt_score === undefined || ev.mt_score === null ? 3 : Number(ev.mt_score);
        if (!Number.isInteger(mtNum) || mtNum < 1 || mtNum > 5) {
          return Response.json({ error: "Invalid mt_score (expected integer 1..5)" }, { status: 400, headers: publicCors });
        }
        const cvssBase = ev.cvss_base === undefined || ev.cvss_base === null ? 0 : Number(ev.cvss_base);
        const dtMin = ev.delta_t_minutes === undefined || ev.delta_t_minutes === null ? 0 : Number(ev.delta_t_minutes);
        const rhoVal = ev.rho === undefined || ev.rho === null ? 1 : Number(ev.rho);
        const carverRaw = ev.carver_raw === undefined || ev.carver_raw === null ? 18 : Number(ev.carver_raw);
        if (
          !Number.isFinite(cvssBase) || cvssBase < 0 || cvssBase > 10 ||
          !Number.isFinite(dtMin) || Math.abs(dtMin) > 1e7 ||
          !Number.isFinite(rhoVal) || rhoVal < 0 || rhoVal > 1e6 ||
          !Number.isFinite(carverRaw) || carverRaw < 6 || carverRaw > 30
        ) {
          return Response.json({ error: "Invalid numeric telemetry field" }, { status: 400, headers: publicCors });
        }
        recordTelemetry(ctx, env, "cli_opt_in", {
          cwe: { id: cweRaw },
          cvss: { version: cvssVer, base_score: cvssBase },
          mitigation_tempo: { score: mtNum },
          delta_t: { status: oodaStatus, delta_t_minutes: dtMin, rho: rhoVal },
          carver_v: { raw_total: carverRaw, gov_cisa_ssvc_decision: ssvcDecision },
        });
        return Response.json({ accepted: true }, { status: 202, headers: publicCors });
      }

      // 8. Admin Threat-Feed Sync Trigger (Protected by VAULT_ACCESS_KEY; no wildcard CORS)
      if (path === "/api/v1/admin/sync" && request.method === "POST") {
        if (!(await verifyVaultKey(request, env))) {
          return Response.json({ error: "Unauthorized: valid Bearer VAULT_ACCESS_KEY required" }, { status: 401, headers: privateHeaders });
        }
        const syncRes = await syncThreatFeedsToD1AndVault(env);
        return Response.json({ ok: true, ...syncRes }, { headers: privateHeaders });
      }

      // 9. Private R2 Vault Gateway (/api/v1/vault and /api/v1/vault/:key+) — Strictly Key-Gated & Streamed
      if (path === "/api/v1/vault" || path.startsWith("/api/v1/vault/")) {
        if (!(await verifyVaultKey(request, env))) {
          return Response.json({ error: "Unauthorized: valid Bearer VAULT_ACCESS_KEY required for delta-t-vault" }, { status: 401, headers: privateHeaders });
        }
        if (!["GET", "PUT", "DELETE"].includes(request.method)) {
          return Response.json({ error: "Method not allowed" }, { status: 405, headers: { ...privateHeaders, Allow: "GET, PUT, DELETE" } });
        }
        const rawSuffix = path.slice("/api/v1/vault".length);
        if ((rawSuffix === "" || rawSuffix === "/") && request.method === "GET") {
          const prefixRaw = url.searchParams.get("prefix");
          let prefix = undefined;
          if (prefixRaw) {
            const validPrefix = validateVaultKeyPath(encodeURIComponent(prefixRaw).replace(/%2F/g, "/"));
            if (!validPrefix) {
              return Response.json({ error: "Invalid vault prefix" }, { status: 400, headers: privateHeaders });
            }
            prefix = validPrefix;
          }
          const listed = await env.VAULT_BUCKET.list({ prefix, limit: 200 });
          return Response.json({
            bucket: "delta-t-vault",
            truncated: listed.truncated,
            objects: listed.objects.map(o => ({
              key: o.key,
              size: o.size,
              etag: o.etag,
              uploaded: o.uploaded,
              customMetadata: o.customMetadata || {},
            })),
          }, { headers: privateHeaders });
        }
        if (!rawSuffix || rawSuffix === "/") {
          return Response.json({ error: "Object key required for PUT/DELETE" }, { status: 400, headers: privateHeaders });
        }
        const objKey = validateVaultKeyPath(rawSuffix.slice(1));
        if (!objKey) {
          return Response.json({ error: "Invalid vault object key" }, { status: 400, headers: privateHeaders });
        }
        if (request.method === "GET") {
          const obj = await env.VAULT_BUCKET.get(objKey);
          if (!obj) return Response.json({ error: "Vault object not found" }, { status: 404, headers: privateHeaders });
          const headers = new Headers(privateHeaders);
          const metaHeaders = new Headers();
          obj.writeHttpMetadata(metaHeaders);
          headers.set("Content-Type", normalizeSafeVaultContentType(metaHeaders.get("Content-Type")));
          headers.set("Content-Disposition", `attachment; filename="${sanitizeDownloadFilename(objKey)}"`);
          headers.set("Content-Security-Policy", "sandbox; default-src 'none'");
          headers.set("ETag", obj.httpEtag);
          return new Response(obj.body, { headers });
        }
        if (request.method === "PUT") {
          const cl = request.headers.get("Content-Length");
          if (cl !== null) {
            const n = Number(cl);
            if (!Number.isFinite(n) || n < 0 || n > VAULT_MAX_UPLOAD_BYTES) {
              return Response.json({ error: `Payload exceeds maximum vault object size (${VAULT_MAX_UPLOAD_BYTES} bytes)` }, { status: 413, headers: privateHeaders });
            }
          }
          const safeCt = normalizeSafeVaultContentType(request.headers.get("Content-Type"));
          const boundedBody = createBoundedStream(request.body, VAULT_MAX_UPLOAD_BYTES);
          let putRes;
          try {
            putRes = await env.VAULT_BUCKET.put(objKey, boundedBody, {
              httpMetadata: { contentType: safeCt },
              customMetadata: { uploaded_at: new Date().toISOString() },
            });
          } catch (putErr) {
            if (putErr instanceof PayloadTooLargeError || String(putErr).includes("maximum allowed size")) {
              return Response.json({ error: `Payload exceeds maximum vault object size (${VAULT_MAX_UPLOAD_BYTES} bytes)` }, { status: 413, headers: privateHeaders });
            }
            throw putErr;
          }
          console.log(JSON.stringify({ message: "vault object stored", key: objKey, size: putRes.size }));
          return Response.json({ ok: true, key: putRes.key, size: putRes.size, etag: putRes.etag }, { status: 201, headers: privateHeaders });
        }
        if (request.method === "DELETE") {
          await env.VAULT_BUCKET.delete(objKey);
          console.log(JSON.stringify({ message: "vault object deleted", key: objKey }));
          return Response.json({ ok: true, deleted: objKey }, { headers: privateHeaders });
        }
      }

      return Response.json({ error: "Not found", path }, { status: 404, headers: isPrivilegedRoute ? privateHeaders : publicCors });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error(JSON.stringify({ message: "unhandled worker error", path, error: msg }));
      return Response.json({ error: "Internal server error" }, { status: 500, headers: isPrivilegedRoute ? privateHeaders : publicCors });
    }
  },

  async scheduled(controller, env, ctx) {
    ctx.waitUntil(
      syncThreatFeedsToD1AndVault(env).catch(err => {
        console.error(JSON.stringify({ message: "scheduled sync failed", cron: controller.cron, error: String(err) }));
      })
    );
  },
};
