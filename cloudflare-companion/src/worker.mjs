// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 ThatRetiredDude
// Δt (delta-t) 0.4.5 — Cloudflare Edge Companion (Observatory UI, D1 Intel Mirror, SVG Badges, Private R2 Vault & Telemetry)

import {
  CERTCC_DEPLOYER_TABLE,
  CERTCC_HUMAN_IMPACT_TABLE,
  CISA_SSVC_TABLE,
  CLOCK_ORIGIN_VALUES,
  CVSS4_LEVELS,
  CVSS4_LOOKUP,
  CVSS4_MAX_COMPOSED,
  CVSS4_MAX_SEVERITY,
  CWE_PROFILES,
  VRT_ALIASES,
  VRT_CATALOG,
} from "./engine_data.mjs";
import { FAVICON_SVG, normalizeSafeOrigin, renderPage } from "./ui/layout.mjs";
import { renderHomePage } from "./ui/home.mjs";
import { renderTriagePage } from "./ui/triage.mjs";
import { renderLedgerPage } from "./ui/ledger.mjs";
import { renderDocsPage } from "./ui/docs.mjs";

const SSVC_COORDINATOR_EQUIVALENT = {
  TRACK: "TRACK",
  "TRACK*": "TRACK*",
  ATTEND: "ATTEND",
  ACT: "ACT",
  DEFER: "TRACK",
  SCHEDULED: "TRACK*",
  "OUT-OF-CYCLE": "ATTEND",
  IMMEDIATE: "ACT",
};

const SAFETY_IMPACT_ALIASES = {
  none: "negligible",
  negligible: "negligible",
  minor: "marginal",
  marginal: "marginal",
  major: "critical",
  critical: "critical",
  catastrophic: "catastrophic",
};

const DEPLOYER_MISSION_IMPACTS = new Set([
  "degraded",
  "mef_support_crippled",
  "mef_failure",
  "mission_failure",
]);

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

function ownGet(obj, key) {
  return obj && Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
}

export function lookupHumanImpactEdge(safetyImpact, missionImpact) {
  const key = `${safetyImpact}|${missionImpact}`;
  const hi = ownGet(CERTCC_HUMAN_IMPACT_TABLE, key);
  if (hi === undefined) {
    throw new Error(`Unknown CERT/CC Human Impact composite: (${safetyImpact}, ${missionImpact})`);
  }
  return hi;
}

function resolveVrtEdge(raw) {
  if (!raw) return null;
  const norm = String(raw).trim().toUpperCase().replace(/[\s-]+/g, "_");
  const canonical = ownGet(VRT_ALIASES, norm) || norm;
  return ownGet(VRT_CATALOG, canonical) || null;
}

const CVE_STRICT_RE = /^CVE-\d{4}-\d{4,7}$/;
const GHSA_STRICT_RE = /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i;
const VRT_PERMALINK_RE = /^VRT:[A-Za-z0-9._:/-]{1,120}$/;
const GH_OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const GH_REPO_RE = /^[A-Za-z0-9._-]{1,100}$/;
const CWE_STRICT_RE = /^CWE-\d{1,5}$/i;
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
const ALLOWED_LEDGER_SSVC_DECISIONS = new Set(["ACT", "ATTEND", "TRACK*", "TRACK"]);
const ALLOWED_SSVC_DECISIONS = new Set([
  "ACT",
  "ATTEND",
  "TRACK*",
  "TRACK",
  "IMMEDIATE",
  "OUT-OF-CYCLE",
  "SCHEDULED",
  "DEFER",
]);
const ALLOWED_CVSS_VERSIONS = new Set(["3.0", "3.1", "4.0", "numeric"]);
const LEDGER_FILTER_TOKEN_RE = /^[A-Za-z0-9_-]{1,64}$/;
const PIXEL_1X1_GIF = new Uint8Array([
  0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00,
  0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00,
  0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02,
  0x44, 0x01, 0x00, 0x3b,
]);

const ALLOWED_EXPOSURES = new Set(["auto", "internet", "auth-internet", "internal", "airgapped"]);
const ALLOWED_MISSION_TIERS = new Set(["auto", "hvasset", "prod", "internal", "sandbox"]);
const ALLOWED_DATA_SENS = new Set(["auto", "secrets-pii", "regulated", "standard", "public"]);
const ALLOWED_CLOCK_ORIGINS = new Set(CLOCK_ORIGIN_VALUES);
const EDGE_SKIP_DIRS = new Set([
  ".git", "node_modules", ".venv", "venv", "env", "dist", "build", "target",
  "__pycache__", "vendor", ".tox", ".mypy_cache", ".pytest_cache", ".next", ".nuxt", "coverage",
]);
const EDGE_NON_PROD_DIRS = new Set([
  "examples", "example", "bench", "benchmarks", "benchmark", "evals", "eval",
  "fixtures", "fixture", "demos", "demo", "samples", "sample", "docs", "doc",
  "errors", "storybook", "stories", "testdata",
]);
const EDGE_TEST_FILE_RE = /^(?:test_[^/]+\.py|[^/]+_test\.(?:py|go|rs)|[^/]+\.(?:test|spec)\.(?:js|ts|jsx|tsx|mjs|cjs)|[^/]+Test\.(?:java|kt|cs))$/i;
const EDGE_SUPPORT_FILE_RE = /^(?:__init__\.py|conftest\.py|compat\.py|common\.(?:py|rs)|mod\.rs|setup\.(?:py|js|ts)|(?:helpers?|utils?|fixtures?)\.[A-Za-z0-9]+)$/i;

export function parseOptionalBool(raw, fieldName = "boolean") {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === "boolean") return raw;
  if (typeof raw === "string") {
    const s = raw.trim().toLowerCase();
    if (s === "") return undefined;
    if (s === "true" || s === "1" || s === "yes") return true;
    if (s === "false" || s === "0" || s === "no") return false;
  }
  throw new Error(`Invalid boolean for ${fieldName} (expected true|false|1|0|yes|no)`);
}

function parseEnumParam(raw, defaultValue, allowedSet, fieldName, allowedDesc) {
  if (raw === undefined || raw === null) return defaultValue;
  if (typeof raw !== "string") {
    throw new Error(`Invalid ${fieldName} (expected ${allowedDesc})`);
  }
  const norm = raw.trim().toLowerCase();
  if (norm === "") return defaultValue;
  if (!allowedSet.has(norm)) {
    throw new Error(`Invalid ${fieldName} (expected ${allowedDesc})`);
  }
  return norm;
}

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

export async function readJsonObject(request, maxBytes = 65536) {
  const cl = request.headers.get("Content-Length");
  if (cl !== null) {
    const clTrim = cl.trim();
    const n = clTrim === "" ? NaN : Number(clTrim);
    if (!Number.isFinite(n) || n < 0 || n > maxBytes) {
      return { ok: false, status: 413, error: `Request body exceeds maximum size (${maxBytes} bytes)` };
    }
  }
  let text = "";
  if (request.body) {
    const reader = request.body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: false });
    const parts = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const chunkBytes = value instanceof Uint8Array
          ? value
          : (ArrayBuffer.isView(value)
            ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
            : new Uint8Array(value));
        totalBytes += chunkBytes.byteLength;
        if (totalBytes > maxBytes) {
          try {
            await reader.cancel("Payload too large");
          } catch (_) {}
          return { ok: false, status: 413, error: `Request body exceeds maximum size (${maxBytes} bytes)` };
        }
        parts.push(decoder.decode(chunkBytes, { stream: true }));
      }
      parts.push(decoder.decode());
      text = parts.join("");
    } catch (_) {
      try {
        await reader.cancel("Read error");
      } catch (__) {}
      return { ok: false, status: 400, error: "Invalid request body" };
    } finally {
      try {
        reader.releaseLock();
      } catch (_) {}
    }
  } else {
    try {
      text = await request.text();
    } catch (_) {
      return { ok: false, status: 400, error: "Invalid request body" };
    }
    if (new TextEncoder().encode(text).byteLength > maxBytes) {
      return { ok: false, status: 413, error: `Request body exceeds maximum size (${maxBytes} bytes)` };
    }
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

function roundup30(val) {
  if (val <= 0) return 0.0;
  const fixed = val.toFixed(10);
  const [intPart, fracPart] = fixed.split(".");
  const tenths = parseInt(intPart, 10) * 10 + parseInt(fracPart[0], 10);
  const hasRem = /[1-9]/.test(fracPart.slice(1));
  return (tenths + (hasRem ? 1 : 0)) / 10.0;
}

function roundHalfUp1dp(numStr) {
  const [intPartRaw, fracPartRaw = ""] = String(numStr).split(".");
  const intVal = Number(intPartRaw);
  const d1 = fracPartRaw.length >= 1 ? Number(fracPartRaw[0]) : 0;
  const d2 = fracPartRaw.length >= 2 ? Number(fracPartRaw[1]) : 0;
  const tenths = intVal * 10 + d1 + (d2 >= 5 ? 1 : 0);
  return Math.max(0, Math.min(100, tenths)) / 10.0;
}

const CVSS3_AV = Object.assign(Object.create(null), { N: 0.85, A: 0.62, L: 0.55, P: 0.2 });
const CVSS3_AC = Object.assign(Object.create(null), { L: 0.77, H: 0.44 });
const CVSS3_PR_U = Object.assign(Object.create(null), { N: 0.85, L: 0.62, H: 0.27 });
const CVSS3_PR_C = Object.assign(Object.create(null), { N: 0.85, L: 0.68, H: 0.5 });
const CVSS3_UI = Object.assign(Object.create(null), { N: 0.85, R: 0.62 });
const CVSS3_CIA = Object.assign(Object.create(null), { H: 0.56, L: 0.22, N: 0 });
const CVSS3_BASE_KEYS = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];
const CVSS3_BASE_VALID = Object.assign(Object.create(null), {
  AV: new Set(["N", "A", "L", "P"]),
  AC: new Set(["L", "H"]),
  PR: new Set(["N", "L", "H"]),
  UI: new Set(["N", "R"]),
  S: new Set(["U", "C"]),
  C: new Set(["N", "L", "H"]),
  I: new Set(["N", "L", "H"]),
  A: new Set(["N", "L", "H"]),
});
const CVSS3_OPT_VALID = Object.assign(Object.create(null), {
  E: new Set(["X", "U", "P", "F", "H"]),
  RL: new Set(["X", "O", "T", "W", "U"]),
  RC: new Set(["X", "U", "R", "C"]),
  CR: new Set(["X", "L", "M", "H"]),
  IR: new Set(["X", "L", "M", "H"]),
  AR: new Set(["X", "L", "M", "H"]),
  MAV: new Set(["X", "N", "A", "L", "P"]),
  MAC: new Set(["X", "L", "H"]),
  MPR: new Set(["X", "N", "L", "H"]),
  MUI: new Set(["X", "N", "R"]),
  MS: new Set(["X", "U", "C"]),
  MC: new Set(["X", "N", "L", "H"]),
  MI: new Set(["X", "N", "L", "H"]),
  MA: new Set(["X", "N", "L", "H"]),
});
const CVSS3_ENV_KEYS = ["CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"];
const CVSS3_E_MULT = Object.assign(Object.create(null), { X: 1.0, H: 1.0, F: 0.97, P: 0.94, U: 0.91 });
const CVSS3_RL_MULT = Object.assign(Object.create(null), { X: 1.0, U: 1.0, W: 0.97, T: 0.96, O: 0.95 });
const CVSS3_RC_MULT = Object.assign(Object.create(null), { X: 1.0, C: 1.0, R: 0.96, U: 0.92 });
const CVSS3_REQ_MULT = Object.assign(Object.create(null), { X: 1.0, M: 1.0, L: 0.5, H: 1.5 });
const CVSS3_EXP_MAT = Object.assign(Object.create(null), { H: "A", F: "A", P: "P", U: "U" });

const CVSS4_BASE_KEYS = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"];
const CVSS4_BASE_VALID = Object.assign(Object.create(null), {
  AV: new Set(["N", "A", "L", "P"]),
  AC: new Set(["L", "H"]),
  AT: new Set(["N", "P"]),
  PR: new Set(["N", "L", "H"]),
  UI: new Set(["N", "P", "A"]),
  VC: new Set(["H", "L", "N"]),
  VI: new Set(["H", "L", "N"]),
  VA: new Set(["H", "L", "N"]),
  SC: new Set(["H", "L", "N"]),
  SI: new Set(["H", "L", "N"]),
  SA: new Set(["H", "L", "N"]),
});
const CVSS4_OPT_VALID = Object.assign(Object.create(null), {
  E: new Set(["X", "A", "P", "U"]),
  CR: new Set(["X", "H", "M", "L"]),
  IR: new Set(["X", "H", "M", "L"]),
  AR: new Set(["X", "H", "M", "L"]),
  MAV: new Set(["X", "N", "A", "L", "P"]),
  MAC: new Set(["X", "L", "H"]),
  MAT: new Set(["X", "N", "P"]),
  MPR: new Set(["X", "N", "L", "H"]),
  MUI: new Set(["X", "N", "P", "A"]),
  MVC: new Set(["X", "H", "L", "N"]),
  MVI: new Set(["X", "H", "L", "N"]),
  MVA: new Set(["X", "H", "L", "N"]),
  MSC: new Set(["X", "H", "L", "N"]),
  MSI: new Set(["X", "S", "H", "L", "N"]),
  MSA: new Set(["X", "S", "H", "L", "N"]),
  S: new Set(["X", "N", "P"]),
  AU: new Set(["X", "N", "Y"]),
  R: new Set(["X", "A", "U", "I"]),
  V: new Set(["X", "D", "C"]),
  RE: new Set(["X", "L", "M", "H"]),
  U: new Set(["X", "Clear", "Green", "Amber", "Red"]),
});
const CVSS4_U_CANON = Object.assign(Object.create(null), {
  X: "X",
  CLEAR: "Clear",
  GREEN: "Green",
  AMBER: "Amber",
  RED: "Red",
});
const CVSS4_INFER_KEYS = ["AT", "VC", "VI", "VA", "SC", "SI", "SA"];
const CBS_NUMERIC_RE = /^(?:CVSS:(?:3\.0|3\.1|4\.0)\/CBS:|CBS:)?(\d+(?:\.\d+)?)$/i;

function computeCvss3ScoresEdge(m, version) {
  const roundup = version === "3.0" ? roundup30 : roundup31;
  const av = ownGet(CVSS3_AV, m.AV);
  const ac = ownGet(CVSS3_AC, m.AC);
  const scChanged = m.S === "C";
  const pr = ownGet(scChanged ? CVSS3_PR_C : CVSS3_PR_U, m.PR);
  const ui = ownGet(CVSS3_UI, m.UI);
  const c = ownGet(CVSS3_CIA, m.C);
  const integ = ownGet(CVSS3_CIA, m.I);
  const a = ownGet(CVSS3_CIA, m.A);

  const iss = 1.0 - (1.0 - c) * (1.0 - integ) * (1.0 - a);
  let baseScore = 0.0;
  if (iss > 0.0) {
    const impact = scChanged
      ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(Math.max(0.0, iss - 0.02), 15)
      : 6.42 * iss;
    if (impact > 0.0) {
      const expl = 8.22 * av * ac * pr * ui;
      const rawScore = scChanged ? 1.08 * (impact + expl) : impact + expl;
      baseScore = roundup(Math.min(rawScore, 10.0));
    }
  }

  const eMult = ownGet(CVSS3_E_MULT, m.E || "X") ?? 1.0;
  const rlMult = ownGet(CVSS3_RL_MULT, m.RL || "X") ?? 1.0;
  const rcMult = ownGet(CVSS3_RC_MULT, m.RC || "X") ?? 1.0;
  const hasEnv = CVSS3_ENV_KEYS.some(k => (m[k] || "X") !== "X");
  let effectiveScore = baseScore;
  if (hasEnv) {
    const cr = ownGet(CVSS3_REQ_MULT, m.CR || "X");
    const ir = ownGet(CVSS3_REQ_MULT, m.IR || "X");
    const ar = ownGet(CVSS3_REQ_MULT, m.AR || "X");
    const msVal = (m.MS && m.MS !== "X") ? m.MS : m.S;
    const modScChanged = msVal === "C";
    const mavVal = (m.MAV && m.MAV !== "X") ? m.MAV : m.AV;
    const macVal = (m.MAC && m.MAC !== "X") ? m.MAC : m.AC;
    const mprVal = (m.MPR && m.MPR !== "X") ? m.MPR : m.PR;
    const muiVal = (m.MUI && m.MUI !== "X") ? m.MUI : m.UI;
    const mcVal = (m.MC && m.MC !== "X") ? m.MC : m.C;
    const miVal = (m.MI && m.MI !== "X") ? m.MI : m.I;
    const maVal = (m.MA && m.MA !== "X") ? m.MA : m.A;

    const mav = ownGet(CVSS3_AV, mavVal);
    const mac = ownGet(CVSS3_AC, macVal);
    const mpr = ownGet(modScChanged ? CVSS3_PR_C : CVSS3_PR_U, mprVal);
    const mui = ownGet(CVSS3_UI, muiVal);
    const mc = ownGet(CVSS3_CIA, mcVal);
    const mi = ownGet(CVSS3_CIA, miVal);
    const ma = ownGet(CVSS3_CIA, maVal);

    const miss = Math.min(1.0 - (1.0 - cr * mc) * (1.0 - ir * mi) * (1.0 - ar * ma), 0.915);
    if (miss <= 0.0) {
      effectiveScore = 0.0;
    } else {
      let modImpact;
      if (!modScChanged) {
        modImpact = 6.42 * miss;
      } else if (version === "3.0") {
        modImpact = 7.52 * (miss - 0.029) - 3.25 * Math.pow(miss - 0.02, 15);
      } else {
        modImpact = 7.52 * (miss - 0.029) - 3.25 * Math.pow(miss * 0.9731 - 0.02, 13);
      }
      if (modImpact <= 0.0) {
        effectiveScore = 0.0;
      } else {
        const modExpl = 8.22 * mav * mac * mpr * mui;
        const modRaw = modScChanged ? 1.08 * (modImpact + modExpl) : (modImpact + modExpl);
        const modBaseRounded = roundup(Math.min(modRaw, 10.0));
        effectiveScore = roundup(modBaseRounded * eMult * rlMult * rcMult);
      }
    }
  } else if (eMult !== 1.0 || rlMult !== 1.0 || rcMult !== 1.0) {
    effectiveScore = roundup(baseScore * eMult * rlMult * rcMult);
  }
  return {
    base_score: Number(baseScore.toFixed(1)),
    effective_score: Number(effectiveScore.toFixed(1)),
  };
}

export function parseCvssEdge(rawInput) {
  if (rawInput === undefined || rawInput === null) {
    throw new Error("CVSS input cannot be empty; provide a CVSS v3.0/v3.1/v4.0 vector or 0.0-10.0 score.");
  }
  const rawText = String(rawInput).trim();
  if (!rawText) {
    throw new Error("CVSS input cannot be empty; provide a CVSS v3.0/v3.1/v4.0 vector or 0.0-10.0 score.");
  }
  if (/[\x00-\x1f\x7f]/.test(rawText)) {
    throw new Error("Invalid CVSS vector or numeric score (control characters not permitted)");
  }
  if (rawText.includes("//") || rawText.startsWith("/") || rawText.endsWith("/")) {
    throw new Error(`Malformed CVSS vector (empty path segment): '${rawText}'`);
  }
  const rawParts = rawText.split("/");
  if (rawParts.some(p => !p.trim())) {
    throw new Error(`Malformed CVSS vector (empty token): '${rawText}'`);
  }

  // Strict MT token validation: trailing-only, no duplicates, value 1..5
  const mtIndices = [];
  for (let idx = 0; idx < rawParts.length; idx++) {
    const p = rawParts[idx].trim();
    if (/^MT:/i.test(p)) {
      if (!/^MT:[1-5]$/i.test(p)) {
        throw new Error(`Invalid MT token '${p}'; expected MT:1..MT:5`);
      }
      mtIndices.push(idx);
    }
  }
  if (mtIndices.length > 1) {
    throw new Error(`Duplicate MT token in CVSS vector: '${rawText}'`);
  }
  if (mtIndices.length === 1 && mtIndices[0] !== rawParts.length - 1) {
    throw new Error(`MT token must appear only as a trailing suffix: '${rawText}'`);
  }
  if (mtIndices.length === 1 && rawParts.length === 1) {
    throw new Error(`Bare MT token without CVSS vector or score: '${rawText}'`);
  }

  let existingMt = null;
  let cleanParts = rawParts.map(p => p.trim());
  if (mtIndices.length === 1) {
    existingMt = parseInt(cleanParts[cleanParts.length - 1].slice(3), 10);
    cleanParts = cleanParts.slice(0, -1);
  }
  const cleanText = cleanParts.join("/");

  // Support bare numeric "8.8", "CBS:8.8", and compat "CVSS:(3.0|3.1|4.0)/CBS:8.8(/MT:x)"
  const cbsMatch = cleanText.match(CBS_NUMERIC_RE);
  if (cbsMatch) {
    const num = parseFloat(cbsMatch[1]);
    if (!Number.isFinite(num) || num < 0.0 || num > 10.0) {
      throw new Error(`Invalid numeric CVSS score (expected 0.0..10.0), got ${cbsMatch[1]}`);
    }
    const sc = roundHalfUp1dp(cbsMatch[1]);
    return {
      raw: String(sc),
      version: "numeric",
      base_score: sc,
      effective_score: sc,
      metrics_known: false,
      metrics: {},
      existing_mt: existingMt,
    };
  }

  if (!cleanParts.length || cleanParts.some(p => !p.includes(":"))) {
    throw new Error(`Invalid CVSS vector syntax: '${rawText}'`);
  }

  let ver = null;
  const m = Object.create(null);
  const canonicalParts = [];
  for (let idx = 0; idx < cleanParts.length; idx++) {
    const part = cleanParts[idx];
    const colonIdx = part.indexOf(":");
    const ku = part.slice(0, colonIdx).trim().toUpperCase();
    const vu = part.slice(colonIdx + 1).trim().toUpperCase();
    if (!ku || !vu) {
      throw new Error(`Malformed CVSS metric segment: '${part}'`);
    }
    if (ku === "CVSS") {
      if (idx !== 0 || ver !== null) {
        throw new Error(`CVSS version prefix must appear only once at index 0: '${rawText}'`);
      }
      ver = vu;
      canonicalParts.push(`CVSS:${vu}`);
    } else {
      if (Object.prototype.hasOwnProperty.call(m, ku)) {
        throw new Error(`Duplicate CVSS metric '${ku}' in '${rawText}'`);
      }
      m[ku] = vu;
      canonicalParts.push(`${ku}:${vu}`);
    }
  }

  if (ver === null) {
    ver = CVSS4_INFER_KEYS.some(k => Object.prototype.hasOwnProperty.call(m, k)) ? "4.0" : "3.1";
    canonicalParts.unshift(`CVSS:${ver}`);
  }
  if (ver !== "3.0" && ver !== "3.1" && ver !== "4.0") {
    throw new Error(`Unsupported CVSS version '${ver}'; supported versions are 3.0, 3.1, 4.0.`);
  }

  if (ver === "4.0" && Object.prototype.hasOwnProperty.call(m, "U")) {
    const uCanon = ownGet(CVSS4_U_CANON, m.U);
    if (uCanon !== undefined) {
      m.U = uCanon;
      for (let i = 0; i < canonicalParts.length; i++) {
        if (canonicalParts[i].startsWith("U:")) {
          canonicalParts[i] = `U:${uCanon}`;
        }
      }
    }
  }

  const canonicalVector = canonicalParts.join("/");

  if (ver === "3.1" || ver === "3.0") {
    const missing = CVSS3_BASE_KEYS.filter(k => !Object.prototype.hasOwnProperty.call(m, k));
    if (missing.length > 0) {
      throw new Error(`CVSS ${ver} vector missing mandatory base metrics: ${missing.join(", ")}`);
    }
    for (const [k, v] of Object.entries(m)) {
      const allowed = ownGet(CVSS3_BASE_VALID, k) || ownGet(CVSS3_OPT_VALID, k);
      if (!allowed) {
        throw new Error(`Unknown CVSS ${ver} metric '${k}'`);
      }
      if (!allowed.has(v)) {
        throw new Error(`Invalid CVSS ${ver} value ${k}:${v}`);
      }
    }

    const scores = computeCvss3ScoresEdge(m, ver);
    const m3 = (key) => {
      const mod = ownGet(m, `M${key}`);
      return (mod !== undefined && mod !== "X") ? mod : m[key];
    };
    const sc3 = m3("S") === "C";
    const mc3 = m3("C");
    const mi3 = m3("I");
    return {
      raw: canonicalVector,
      version: ver,
      base_score: scores.base_score,
      effective_score: scores.effective_score,
      metrics_known: true,
      metrics: { ...m },
      AV: m3("AV"),
      AC: m3("AC"),
      PR: m3("PR"),
      UI: m3("UI"),
      C: mc3,
      I: mi3,
      A: m3("A"),
      subsequent_high: sc3 && (mc3 === "H" || mi3 === "H"),
      subsequent_any: sc3,
      safety_impact: false,
      AU: null,
      RE: null,
      E: ownGet(CVSS3_EXP_MAT, m.E || "X") || null,
      existing_mt: existingMt,
    };
  }

  // CVSS v4.0 strict validation
  if (!canonicalVector.startsWith("CVSS:4.0/")) {
    throw new Error(`Invalid CVSS 4.0 vector prefix: '${rawText}'`);
  }
  const missing4 = CVSS4_BASE_KEYS.filter(k => !Object.prototype.hasOwnProperty.call(m, k));
  if (missing4.length > 0) {
    throw new Error(`CVSS 4.0 vector missing mandatory base metrics: ${missing4.join(", ")}`);
  }
  for (const [k, v] of Object.entries(m)) {
    const allowed = ownGet(CVSS4_BASE_VALID, k) || ownGet(CVSS4_OPT_VALID, k);
    if (!allowed) {
      throw new Error(`Unknown CVSS 4.0 metric '${k}'`);
    }
    if (!allowed.has(v)) {
      throw new Error(`Invalid CVSS 4.0 value ${k}:${v}`);
    }
  }
  // Exact FIRST.org CVSS v4.0 MacroVector (EQ1-EQ6) + max-severity distance interpolation
  const cvss4Score = computeCvss4Edge(m);
  const vc = cvss4Metric(m, "VC");
  const vi = cvss4Metric(m, "VI");
  const va = cvss4Metric(m, "VA");
  const sc = cvss4Metric(m, "SC");
  const si = cvss4Metric(m, "SI");
  const sa = cvss4Metric(m, "SA");
  const safety = m.S === "P" || m.MSI === "S" || m.MSA === "S";
  return {
    raw: canonicalVector,
    version: "4.0",
    base_score: cvss4Score.score,
    effective_score: cvss4Score.score,
    macro_vector: cvss4Score.macro,
    metrics_known: true,
    metrics: { ...m },
    AV: cvss4Metric(m, "AV"),
    AC: cvss4Metric(m, "AC"),
    AT: cvss4Metric(m, "AT"),
    PR: cvss4Metric(m, "PR"),
    UI: cvss4Metric(m, "UI"),
    C: vc,
    I: vi,
    A: va,
    subsequent_high: sc === "H" || si === "H" || si === "S" || sa === "S",
    subsequent_any: sc !== "N" || si !== "N" || sa !== "N",
    safety_impact: safety,
    AU: (m.AU === "Y" || m.AU === "N") ? m.AU : null,
    RE: (m.RE === "L" || m.RE === "M" || m.RE === "H") ? m.RE : null,
    E: (m.E === "A" || m.E === "P" || m.E === "U") ? m.E : null,
    existing_mt: existingMt,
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
  const eq5 = e === "A" ? 0 : (e === "P" ? 1 : (e === "U" ? 2 : 0));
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

function computeOodaEdge({
  mt,
  a,
  v,
  rz,
  in_kev,
  kev_ransomware,
  has_poc,
  contact_observed = false,
  clock_origin = "unknown",
  exploit_maturity = null,
  epss,
  confidence = "high",
}) {
  const tau_d = MT_TAU_D[mt] || 2880;
  let t_a = (a + v + rz) / 3.0;
  const activeSignal = Boolean(in_kev || contact_observed || exploit_maturity === "A");
  if (a === 1) t_a = Math.min(t_a, activeSignal ? 3.0 : 2.0);
  else if (a === 2) t_a = Math.min(t_a, activeSignal ? 3.5 : 2.8);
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
  if (contact_observed) {
    if (a >= 4) tau_a = Math.min(tau_a, 15.0);
    else if (a === 3) tau_a = Math.min(tau_a, 30.0);
    else tau_a = Math.min(tau_a, 60.0);
  } else if (kev_ransomware && a >= 4) tau_a = Math.min(tau_a, 15.0);
  else if (kev_ransomware && a === 3) tau_a = Math.min(tau_a, 30.0);
  else if ((in_kev || exploit_maturity === "A") && a >= 4) tau_a = Math.min(tau_a, 30.0);
  else if ((has_poc || exploit_maturity === "P") && a >= 4) tau_a = Math.min(tau_a, 120.0);
  tau_a = Math.round(tau_a * 10) / 10;

  const delta_t = tau_a - tau_d;
  const spread = confidence === "high" ? 0.25 : (confidence === "low" ? 0.60 : 0.40);
  const p10 = tau_a * (1 - spread) - tau_d * (1 + spread);
  const p90 = tau_a * (1 + spread) - tau_d * Math.max(0.2, 1 - spread);
  const rho = tau_a / tau_d;
  const log10_rho = Math.log10(Math.max(rho, 1e-6));
  const status = rho >= 1.5 ? "INSIDE" : (rho >= 0.67 ? "CONTESTED" : "BEHIND");

  const survNote = "Constant-hazard FIRST EPSS population-level exploitation-activity prior; not an asset-specific breach probability.";
  let survival = null;
  if (typeof epss === "number" && Number.isFinite(epss) && epss >= 0 && epss <= 1) {
    if (epss === 1) {
      survival = {
        lambda_per_day: null,
        p_exploitation_activity_14d_unmitigated: 1,
        p_exploitation_activity_14d_guarded: 1,
        modeled_14d_exposure_reduction: 0,
        assumption_note: survNote,
      };
    } else if (epss === 0) {
      survival = {
        lambda_per_day: 0,
        p_exploitation_activity_14d_unmitigated: 0,
        p_exploitation_activity_14d_guarded: 0,
        modeled_14d_exposure_reduction: 0,
        assumption_note: survNote,
      };
    } else {
      const lamMin = -Math.log(1 - epss) / 43200.0;
      const p14 = 1 - Math.exp(-lamMin * 20160);
      const effMin = Math.min(tau_d, 20160) + 0.2 * Math.max(0, 20160 - tau_d);
      const pGuard = 1 - Math.exp(-lamMin * effMin);
      const pUnmit = Number(p14.toFixed(5));
      const pGuardVal = Number(pGuard.toFixed(5));
      const relRed = p14 > 0 ? Number(((p14 - pGuard) / p14).toFixed(4)) : 0;
      survival = {
        lambda_per_day: Number((lamMin * 1440).toFixed(6)),
        p_exploitation_activity_14d_unmitigated: pUnmit,
        p_exploitation_activity_14d_guarded: pGuardVal,
        modeled_14d_exposure_reduction: relRed,
        assumption_note: survNote,
      };
    }
  }

  const bandHuman = `[${fmtSigned(p10)} .. ${fmtSigned(p90)}]`;
  return {
    tau_d_minutes: tau_d,
    tau_d_human: fmtDur(tau_d),
    tau_a_minutes: tau_a,
    tau_a_human: fmtDur(tau_a),
    adversary_tempo_index: Number(((a + v + rz) / 3).toFixed(2)),
    delta_t_minutes: Number(delta_t.toFixed(1)),
    delta_t_human: fmtSigned(delta_t),
    tempo_band_min_minutes: Number(p10.toFixed(1)),
    tempo_band_max_minutes: Number(p90.toFixed(1)),
    tempo_band_human: bandHuman,
    telemetry_confidence: confidence,
    kev_ransomware: Boolean(kev_ransomware),
    contact_observed: Boolean(contact_observed),
    clock_origin: clock_origin || "unknown",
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

function makeFailedRepoTelemetry(fullName, inspectionStatus) {
  return {
    full_name: fullName,
    visibility: "unknown",
    confidence: "low",
    inspection_status: inspectionStatus,
    stars: null,
    forks: null,
    has_ci: false,
    has_ci_workflows: false,
    has_ci_test_execution: false,
    has_tests: false,
    has_test_files: false,
    has_guard: false,
    tree_truncated: false,
  };
}

function isSubstantiveTestFilePath(rawPath) {
  const norm = String(rawPath || "").replace(/\\/g, "/").replace(/^\/+/, "");
  if (!norm) return false;
  const low = norm.toLowerCase();
  if (low.startsWith(".github/")) return false;
  const parts = norm.split("/").filter(Boolean);
  if (parts.length === 0) return false;
  const dirParts = parts.slice(0, -1).map(seg => seg.toLowerCase());
  if (dirParts.some(seg => EDGE_SKIP_DIRS.has(seg) || EDGE_NON_PROD_DIRS.has(seg))) {
    return false;
  }
  const fname = parts[parts.length - 1];
  if (EDGE_SUPPORT_FILE_RE.test(fname)) return false;
  return EDGE_TEST_FILE_RE.test(fname);
}

export async function inspectGithubRepoLight(repoRaw, env) {
  const parsed = parseGithubSlug(repoRaw);
  if (!parsed) {
    return makeFailedRepoTelemetry(sanitizeRepoDisplay(repoRaw), "unavailable");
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
      return makeFailedRepoTelemetry(parsed.slug, r.status === 404 ? "unavailable" : "failed");
    }
    const meta = await r.json();
    const fullName = sanitizeRepoDisplay(meta.full_name || parsed.slug);
    const visibility = meta.private ? "private" : "public";
    const stars = meta.stargazers_count ?? 0;
    const forks = meta.forks_count ?? 0;
    const branch = meta.default_branch || "main";

    let tr;
    try {
      tr = await fetch(`https://api.github.com/repos/${encOwner}/${encRepo}/git/trees/${encodeURIComponent(branch)}?recursive=1`, {
        headers,
        cf: { cacheTtl: 900, cacheEverything: true },
        signal: AbortSignal.timeout(8000),
      });
    } catch (_) {
      tr = null;
    }

    if (!tr || !tr.ok) {
      return {
        full_name: fullName,
        visibility,
        confidence: "low",
        inspection_status: "partial",
        stars,
        forks,
        has_ci: false,
        has_ci_workflows: false,
        has_ci_test_execution: false,
        has_tests: false,
        has_test_files: false,
        has_guard: false,
        tree_truncated: false,
      };
    }

    let td;
    try {
      td = await tr.json();
    } catch (_) {
      return {
        full_name: fullName,
        visibility,
        confidence: "low",
        inspection_status: "partial",
        stars,
        forks,
        has_ci: false,
        has_ci_workflows: false,
        has_ci_test_execution: false,
        has_tests: false,
        has_test_files: false,
        has_guard: false,
        tree_truncated: false,
      };
    }

    const treeTruncated = Boolean(td?.truncated);
    let has_ci_workflows = false;
    let has_test_files = false;
    for (const item of Array.isArray(td?.tree) ? td.tree : []) {
      if (item?.type === "tree") continue;
      const rawPath = String(item?.path || "");
      const p = rawPath.toLowerCase();
      if (p.startsWith(".github/workflows/") && (p.endsWith(".yml") || p.endsWith(".yaml"))) {
        has_ci_workflows = true;
      }
      if (!has_test_files && isSubstantiveTestFilePath(rawPath)) {
        has_test_files = true;
      }
    }
    return {
      full_name: fullName,
      visibility,
      confidence: treeTruncated ? "medium" : "high",
      inspection_status: treeTruncated ? "truncated" : "ok",
      stars,
      forks,
      has_ci: false,
      has_ci_workflows,
      has_ci_test_execution: false,
      has_tests: false,
      has_test_files,
      has_guard: false,
      tree_truncated: treeTruncated,
    };
  } catch (_) {
    return makeFailedRepoTelemetry(parsed.slug, "failed");
  }
}

export async function runEdgeAssessment(params, env) {
  const repoTarget = params.repo || "vercel/next.js";
  const exposure = parseEnumParam(params.exposure, "internet", ALLOWED_EXPOSURES, "exposure", "auto|internet|auth-internet|internal|airgapped");
  const parsedMissionTier = parseEnumParam(params.mission_tier, null, ALLOWED_MISSION_TIERS, "mission_tier", "auto|hvasset|prod|internal|sandbox");
  const parsedMissionAlias = parseEnumParam(params.mission, null, ALLOWED_MISSION_TIERS, "mission_tier", "auto|hvasset|prod|internal|sandbox");
  const missionTier = parsedMissionTier !== null ? parsedMissionTier : (parsedMissionAlias !== null ? parsedMissionAlias : "prod");
  const dataSens = parseEnumParam(params.data, "standard", ALLOWED_DATA_SENS, "data", "auto|secrets-pii|regulated|standard|public");
  const rawRole = params.ssvc_role === undefined || params.ssvc_role === null || String(params.ssvc_role).trim() === ""
    ? "coordinator"
    : String(params.ssvc_role).trim().toLowerCase();
  if (rawRole !== "coordinator" && rawRole !== "deployer") {
    throw new Error("Invalid ssvc_role (expected 'coordinator' or 'deployer')");
  }
  const ssvcRole = rawRole;

  const rawSafety = params.safety_impact === undefined || params.safety_impact === null || String(params.safety_impact).trim() === ""
    ? "auto"
    : String(params.safety_impact).trim().toLowerCase();
  if (rawSafety !== "auto" && !ownGet(SAFETY_IMPACT_ALIASES, rawSafety)) {
    throw new Error("Invalid safety_impact (expected auto|none|negligible|minor|marginal|major|critical|catastrophic)");
  }
  const rawSsvcExposure = params.ssvc_exposure === undefined || params.ssvc_exposure === null || String(params.ssvc_exposure).trim() === ""
    ? "auto"
    : String(params.ssvc_exposure).trim().toLowerCase();
  if (!["auto", "small", "controlled", "open"].includes(rawSsvcExposure)) {
    throw new Error("Invalid ssvc_exposure (expected auto|small|controlled|open)");
  }
  const rawMissionImpact = params.mission_impact === undefined || params.mission_impact === null || String(params.mission_impact).trim() === ""
    ? "auto"
    : String(params.mission_impact).trim().toLowerCase().replace(/\s+/g, "_");
  if (rawMissionImpact !== "auto" && !DEPLOYER_MISSION_IMPACTS.has(rawMissionImpact)) {
    throw new Error("Invalid mission_impact (expected auto|degraded|mef_support_crippled|mef_failure|mission_failure)");
  }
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
  const cweProf = ownGet(CWE_PROFILES, cweNumKey) || ownGet(CWE_PROFILES, cweId) || {
    name: `${cweId} (Standard Heuristic Profile)`,
    family: "generic",
    r: 3,
    v: 3,
    rz: 3,
    e: 3,
    rebuild: false,
    hint: "Gate vulnerable code path via input validation clamp, IAM restriction, or feature toggle",
  };

  const hasExplicitCvss = params.cvss !== undefined && params.cvss !== null && !(typeof params.cvss === "string" && params.cvss.trim() === "");
  const cvssInput = hasExplicitCvss
    ? params.cvss
    : (intel?.advisory?.cvss_vector || vrtPreset?.cvss || "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N");
  const cvss = parseCvssEdge(cvssInput);

  const inKevDirect = parseOptionalBool(params.in_kev, "in_kev");
  const inKevAlias = parseOptionalBool(params.kev, "kev");
  const inKevParam = inKevDirect !== undefined ? inKevDirect : inKevAlias;
  const inKev = inKevParam !== undefined ? inKevParam : Boolean(intel?.kev);
  const kevRansomwareParam = parseOptionalBool(params.kev_ransomware, "kev_ransomware");
  const kevRansomware = kevRansomwareParam !== undefined
    ? kevRansomwareParam
    : String(intel?.kev?.ransomware_use || "").toLowerCase() === "known";
  let epss = intel?.epss?.epss ?? vrtPreset?.epss ?? null;
  if (params.epss !== undefined && params.epss !== null && !(typeof params.epss === "string" && params.epss.trim() === "")) {
    if (typeof params.epss === "boolean") {
      throw new Error("Invalid epss (expected finite number between 0 and 1)");
    }
    const parsedEpss = Number(params.epss);
    if (!Number.isFinite(parsedEpss) || parsedEpss < 0 || parsedEpss > 1) {
      throw new Error("Invalid epss (expected finite number between 0 and 1)");
    }
    epss = parsedEpss;
  }
  const epssPct = intel?.epss?.percentile ?? null;
  const hasPocDirect = parseOptionalBool(params.has_poc, "has_poc");
  const hasPocAlias = parseOptionalBool(params.poc, "poc");
  const hasPocParam = hasPocDirect !== undefined ? hasPocDirect : hasPocAlias;
  const hasPoc = hasPocParam !== undefined ? hasPocParam : Boolean(vrtPreset?.poc);
  const contactObservedParam = parseOptionalBool(params.contact_observed, "contact_observed");
  const rawClockOrigin = params.clock_origin === undefined || params.clock_origin === null || String(params.clock_origin).trim() === ""
    ? "unknown"
    : String(params.clock_origin).trim().toLowerCase().replace(/[\s_]+/g, "-");
  if (!ALLOWED_CLOCK_ORIGINS.has(rawClockOrigin)) {
    throw new Error(`Invalid clock_origin (expected ${CLOCK_ORIGIN_VALUES.join("|")})`);
  }
  if (rawClockOrigin === "contact-observed" && contactObservedParam === false) {
    throw new Error("Conflicting inputs: clock_origin='contact-observed' cannot be combined with contact_observed=false");
  }
  const contactObserved = contactObservedParam === true || rawClockOrigin === "contact-observed";
  const clockOrigin = (contactObserved && rawClockOrigin === "unknown") ? "contact-observed" : rawClockOrigin;
  const hasWaf = parseOptionalBool(params.waf, "waf") === true;

  const zeroImpact = cvss.metrics_known && cvss.base_score === 0.0 && !cvss.safety_impact;
  const lowOnlyImpact = cvss.metrics_known && cvss.base_score > 0 && cvss.C !== "H" && cvss.I !== "H" && cvss.A !== "H" && !cvss.subsequent_high && !cvss.safety_impact && !(inKev || contactObserved || cvss.E === "A");

  let C = missionTier === "hvasset" ? 5 : (missionTier === "prod" ? 4 : (missionTier === "internal" ? 3 : (missionTier === "sandbox" ? 1 : 2)));
  if (missionTier !== "sandbox") {
    if ((repo.forks || 0) >= 100) C = Math.max(C, 4);
    if ((repo.forks || 0) >= 2000) C = 5;
    if (dataSens === "secrets-pii") C = 5;
  } else if (dataSens === "secrets-pii") {
    C = 2;
  }
  if (cvss.safety_impact) C = 5;

  const avMap = Object.assign(Object.create(null), { N: 5, A: 3, L: 2, P: 1 });
  let A = cvss.metrics_known ? (ownGet(avMap, cvss.AV) ?? 4) : (cvss.base_score >= 8 ? 4 : (cvss.base_score >= 4 ? 3 : 2));
  if (cvss.metrics_known) {
    if (cvss.PR === "H") A -= 1;
    else if (cvss.PR === "L" && (cvss.UI === "R" || cvss.UI === "A")) A -= 1;
    if (cvss.UI === "R" || cvss.UI === "A" || cvss.UI === "P") A -= 1;
  }
  if (exposure === "airgapped") A = 1;
  else if (exposure === "internal") A = Math.min(A, 3);
  else if (exposure === "auth-internet") A = Math.min(A, 4);
  else if (exposure === "internet" && !cvss.metrics_known) A = Math.max(A, 5);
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
  else if (cvss.AU === "N" && !inKev && !hasPoc && !contactObserved) V -= 1;
  if (contactObserved || kevRansomware || inKev || cvss.E === "A") V = 5;
  else if (hasPoc || cvss.E === "P") {
    const pocFriction = cvss.metrics_known && (cvss.AC === "H" || cvss.AT === "P" || cvss.UI === "R" || cvss.UI === "A");
    const pocFloor = (lowOnlyImpact && pocFriction) ? 3 : ((pocFriction || lowOnlyImpact) ? 4 : 5);
    V = Math.max(V, pocFloor);
  }
  if (typeof epss === "number") {
    if (epss >= 0.5) V = Math.max(V, 5);
    else if (epss >= 0.15 || (epssPct && epssPct >= 0.95 && epss >= 0.03)) V = Math.max(V, 4);
    else if (epss < 0.01 && !inKev && !hasPoc && !contactObserved && cvss.E !== "A" && cvss.E !== "P") V -= 1;
  }
  if (zeroImpact && !inKev && !hasPoc && !contactObserved && cvss.E !== "A" && cvss.E !== "P") V = 1;
  V = clamp(V);

  let E = zeroImpact ? 1 : (lowOnlyImpact ? Math.min(cweProf.e, 3) : cweProf.e);
  if (!zeroImpact) {
    if (missionTier === "hvasset") E = Math.max(E, (dataSens === "secrets-pii" || cweProf.family !== "availability") ? 5 : 4);
    else if (missionTier === "prod" && (dataSens === "secrets-pii" || dataSens === "regulated")) E = Math.max(E, 4);
    else if (missionTier === "sandbox") E = Math.min(E, dataSens === "secrets-pii" ? 3 : 2);
    if (cvss.safety_impact) E = 5;
    else if (cvss.subsequent_high && missionTier !== "sandbox") E = Math.max(E, 5);
    else if (cvss.subsequent_any && !cvss.subsequent_high && missionTier !== "sandbox") E = Math.min(4, Math.max(E, E + 1));
    if ((repo.forks || 0) >= 2000 && missionTier !== "sandbox") E = 5;
  }
  E = clamp(E);

  let Rz = cweProf.rz;
  if (repo.visibility === "public") Rz = Math.max(Rz, (repo.stars || 0) >= 1000 ? 5 : 4);
  if (contactObserved || inKev || kevRansomware || (typeof epss === "number" && epss >= 0.3)) Rz = 5;
  Rz = clamp(Rz);

  let explicitMt = null;
  if (params.mt !== undefined && params.mt !== null && !(typeof params.mt === "string" && params.mt.trim() === "")) {
    if (typeof params.mt === "boolean") {
      throw new Error("Invalid mt (expected integer between 1 and 5)");
    }
    const parsedMt = Number(params.mt);
    if (!Number.isInteger(parsedMt) || parsedMt < 1 || parsedMt > 5) {
      throw new Error("Invalid mt (expected integer between 1 and 5)");
    }
    explicitMt = parsedMt;
  }
  let mt = explicitMt !== null ? explicitMt : 2;
  if (explicitMt === null) {
    // Conservative unknown-is-not-verified edge MT: lightweight tree scan cannot inspect
    // workflow YAML commands or AST test bodies, so award at most +1 (to MT:3 Standard)
    // only when BOTH workflow files AND substantive test-named code files exist on an intact tree.
    if (repo.inspection_status === "ok" && !repo.tree_truncated && repo.has_ci_workflows && repo.has_test_files) {
      mt += 1;
    }
    if (hasWaf && !cweProf.rebuild) mt += 1;
    if (cweProf.rebuild && (cweProf.family !== "memory-safety" || !hasWaf)) mt = Math.min(mt, 3);
    if (cvss.RE === "H") mt = Math.min(mt, 3);
    mt = clamp(mt);
  }

  let ssvcExp;
  let exploitationSource;
  if (contactObserved) {
    ssvcExp = "active";
    exploitationSource = "operator_contact_observed";
  } else if (inKev) {
    ssvcExp = "active";
    exploitationSource = "cisa_kev";
  } else if (cvss.E === "A") {
    ssvcExp = "active";
    exploitationSource = "cvss_exploit_maturity";
  } else if (typeof epss === "number" && epss >= 0.7) {
    ssvcExp = "active";
    exploitationSource = "epss_inferred";
  } else if (hasPoc) {
    ssvcExp = "poc";
    exploitationSource = "confirmed_poc";
  } else if (cvss.E === "P") {
    ssvcExp = "poc";
    exploitationSource = "cvss_exploit_maturity";
  } else if (typeof epss === "number" && epss >= 0.15) {
    ssvcExp = "poc";
    exploitationSource = "epss_inferred";
  } else {
    ssvcExp = "none";
    exploitationSource = "default_none";
  }

  let ssvcAuto;
  let automatableSource;
  if (cvss.AU === "Y" || cvss.AU === "N") {
    ssvcAuto = cvss.AU === "Y" ? "yes" : "no";
    automatableSource = "cvss4_au";
  } else {
    ssvcAuto = (A >= 4 && V >= 4 && Rz >= 4) ? "yes" : "no";
    automatableSource = "carver_inferred";
  }

  const cvssTechTotal = (cvss.metrics_known && cvss.C === "H" && cvss.I === "H") || Boolean(cvss.subsequent_high);
  let ssvcTech;
  let technicalImpactSource;
  if (cvssTechTotal) {
    ssvcTech = "total";
    technicalImpactSource = "cvss_cia_inferred";
  } else if (R >= 5 || (E >= 5 && R >= 4)) {
    ssvcTech = "total";
    technicalImpactSource = "carver_inferred";
  } else {
    ssvcTech = "partial";
    technicalImpactSource = cvss.metrics_known ? "cvss_cia_inferred" : "carver_inferred";
  }

  let ssvcMiss;
  let missionWellbeingSource;
  if (missionTier === "sandbox" && !cvss.safety_impact) {
    ssvcMiss = "low";
    missionWellbeingSource = "mission_tier_inferred";
  } else if (missionTier === "hvasset") {
    ssvcMiss = "high";
    missionWellbeingSource = "mission_tier_inferred";
  } else if (cvss.safety_impact) {
    ssvcMiss = "high";
    missionWellbeingSource = "cvss4_safety_inferred";
  } else if (C >= 5) {
    ssvcMiss = "high";
    missionWellbeingSource = "carver_c_inferred";
  } else if (C >= 3) {
    ssvcMiss = "medium";
    missionWellbeingSource = "carver_c_inferred";
  } else {
    ssvcMiss = "low";
    missionWellbeingSource = "carver_c_inferred";
  }

  // Authentic CERT/CC Deployer v1.0.0 inputs (System Exposure + 16-row Human Impact composite)
  let deployerExp;
  let exposureSource;
  if (rawSsvcExposure !== "auto") {
    deployerExp = rawSsvcExposure;
    exposureSource = "operator_explicit";
  } else if (exposure !== "auto") {
    if (exposure === "airgapped") deployerExp = "small";
    else if (exposure === "internal") deployerExp = "controlled";
    else deployerExp = "open"; // internet | auth-internet (never silently downgraded by CVSS AV:L/AV:A)
    exposureSource = "system_exposure_flag";
  } else if (cvss.metrics_known && cvss.AV) {
    if (cvss.AV === "P") deployerExp = "small";
    else if (cvss.AV === "L" || cvss.AV === "A") deployerExp = "controlled";
    else deployerExp = "open";
    exposureSource = "cvss_av_inferred";
  } else {
    deployerExp = "open";
    exposureSource = "default_open";
  }

  let deployerSafety;
  let safetyImpactSource;
  if (rawSafety !== "auto") {
    deployerSafety = ownGet(SAFETY_IMPACT_ALIASES, rawSafety);
    safetyImpactSource = "operator_explicit";
  } else if (cvss.safety_impact) {
    deployerSafety = "critical";
    safetyImpactSource = "cvss4_safety_assumed_critical";
  } else {
    deployerSafety = "negligible";
    safetyImpactSource = "default_negligible_unverified";
  }

  let deployerMission;
  let missionImpactSource;
  if (rawMissionImpact !== "auto") {
    deployerMission = rawMissionImpact;
    missionImpactSource = "operator_explicit";
  } else if (missionTier === "hvasset") {
    deployerMission = "mef_failure";
    missionImpactSource = "mission_tier_inferred";
  } else if (missionTier === "prod") {
    deployerMission = "mef_support_crippled";
    missionImpactSource = "mission_tier_inferred";
  } else if (missionTier === "sandbox" || missionTier === "internal") {
    deployerMission = "degraded";
    missionImpactSource = "mission_tier_inferred";
  } else {
    deployerMission = C >= 5 ? "mef_failure" : (C >= 3 ? "mef_support_crippled" : "degraded");
    missionImpactSource = "carver_c_inferred";
  }
  const deployerHi = lookupHumanImpactEdge(deployerSafety, deployerMission);

  let ssvc;
  let ssvcTreeId;
  let ssvcTree;
  if (ssvcRole === "deployer") {
    ssvcTreeId = "certcc_deployer_1_0_0";
    const depKey = `${ssvcExp}|${deployerExp}|${ssvcAuto}|${deployerHi}`;
    ssvc = ownGet(CERTCC_DEPLOYER_TABLE, depKey);
    if (ssvc === undefined) {
      throw new Error(`Unknown CERT/CC Deployer SSVC combination: ${depKey}`);
    }
    ssvcTree = {
      role: ssvcRole,
      tree_id: ssvcTreeId,
      exploitation: ssvcExp,
      exposure: deployerExp,
      automatable: ssvcAuto,
      safety_impact: deployerSafety,
      mission_impact: deployerMission,
      human_impact: deployerHi,
      human_impact_tree_id: "certcc_human_impact_1_0_0",
      decision: ssvc,
      coordinator_equivalent: ownGet(SSVC_COORDINATOR_EQUIVALENT, ssvc) || "TRACK",
      input_provenance: {
        exploitation_source: exploitationSource,
        exposure_source: exposureSource,
        automatable_source: automatableSource,
        safety_impact_source: safetyImpactSource,
        mission_impact_source: missionImpactSource,
        human_impact_source: "certcc_human_impact_1_0_0",
      },
    };
  } else {
    ssvcTreeId = "cisa_coordinator_2_0_3";
    const coordKey = `${ssvcExp}|${ssvcAuto}|${ssvcTech}|${ssvcMiss}`;
    ssvc = ownGet(CISA_SSVC_TABLE, coordKey);
    if (ssvc === undefined) {
      throw new Error(`Unknown CISA Coordinator SSVC combination: ${coordKey}`);
    }
    ssvcTree = {
      role: ssvcRole,
      tree_id: ssvcTreeId,
      exploitation: ssvcExp,
      automatable: ssvcAuto,
      technical_impact: ssvcTech,
      mission_wellbeing: ssvcMiss,
      decision: ssvc,
      input_provenance: {
        exploitation_source: exploitationSource,
        automatable_source: automatableSource,
        technical_impact_source: technicalImpactSource,
        mission_wellbeing_source: missionWellbeingSource,
      },
    };
  }

  const ooda = computeOodaEdge({
    mt,
    a: A,
    v: V,
    rz: Rz,
    in_kev: inKev,
    kev_ransomware: kevRansomware,
    has_poc: hasPoc,
    contact_observed: contactObserved,
    clock_origin: clockOrigin,
    exploit_maturity: cvss.E || null,
    epss,
    confidence: repo.confidence,
  });

  const rawTotal = C + A + R + V + E + Rz;
  const norm10 = Number((((rawTotal - 6) / 24) * 10).toFixed(1));
  const preExploitDeficit = (ssvc === "TRACK" || ssvc === "TRACK*" || ssvc === "DEFER" || ssvc === "SCHEDULED") && ooda.status === "BEHIND" && ooda.rho <= 0.25 && A >= 4 && C >= 3;
  const readinessAdvisory = preExploitDeficit
    ? `PRE-EXPLOIT TEMPO DEFICIT (secondary readiness note): Primary SSVC=${ssvc} governs patching, but current MT:${mt} (${ooda.tau_d_human}) trails adversary tempo (ρ=${ooda.rho}x, BEHIND). Pre-stage an 80% guardrail before PoC weaponization.`
    : null;
  const mtOverlay = cvss.version === "numeric" ? `CBS:${cvss.base_score}/MT:${mt}` : `${cvss.raw}/MT:${mt}`;
  const carverVec = `CARVER-V:1.0/C:${C}/A:${A}/R:${R}/V:${V}/E:${E}/Rz:${Rz}/MT:${mt}`;
  const evidenceProvenance = (hasWaf || explicitMt !== null) ? "operator_asserted" : "static_analysis";
  const evidenceLevel = (hasWaf || explicitMt !== null) ? "configured" : "static";

  return {
    schema_version: "carver-v/1.1-draft",
    tool: { name: "delta-t-edge", version: env.APP_VERSION || "0.4.5" },
    target_repo: repo.full_name,
    visibility: repo.visibility,
    telemetry_confidence: repo.confidence,
    repo_inspection: {
      status: repo.inspection_status,
      confidence: repo.confidence,
      tree_truncated: repo.tree_truncated,
      has_ci_workflows: repo.has_ci_workflows,
      has_ci_test_execution: repo.has_ci_test_execution,
      has_test_files: repo.has_test_files,
    },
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
    ssvc_role: ssvcRole,
    mt_overlay: mtOverlay,
    mitigation_tempo: {
      score: mt,
      label: MT_LABELS[mt],
      tau_d_human: ooda.tau_d_human,
      action: cweProf.hint,
      evidence_level: evidenceLevel,
      evidence_provenance: evidenceProvenance,
    },
    standalone_mitigation_tempo: {
      token: `MT:${mt}`,
      score: mt,
      label: MT_LABELS[mt],
      est_80pct_minutes: ooda.tau_d_minutes,
      eta: ooda.eta,
      evidence_level: evidenceLevel,
      evidence_provenance: evidenceProvenance,
      mt_overlay: mtOverlay,
      recommended_80pct_action: cweProf.hint,
    },
    delta_t: ooda,
    carver_v: {
      vector: carverVec,
      raw_total: rawTotal,
      normalized_10: norm10,
      axes: { C, A, R, V, E, Rz, MT: mt },
      ssvc_decision: ssvc,
      gov_cisa_ssvc_decision: ssvcRole === "coordinator" ? ssvc : null,
      ssvc_decision_tree: ssvcTree,
      pre_exploit_tempo_deficit: preExploitDeficit,
      readiness_advisory: readinessAdvisory,
    },
  };
}

function recordTelemetry(ctx, env, source, res) {
  const ssvcVal = res.carver_v.ssvc_decision || res.carver_v.gov_cisa_ssvc_decision || "TRACK";
  ctx.waitUntil((async () => {
    try {
      if (env.TELEMETRY && typeof env.TELEMETRY.writeDataPoint === "function") {
        env.TELEMETRY.writeDataPoint({
          blobs: [
            source,
            res.cwe.id,
            res.cvss.version,
            res.delta_t.status,
            ssvcVal,
          ],
          doubles: [
            res.cvss.base_score,
            res.carver_v.raw_total,
            res.mitigation_tempo.score,
            res.delta_t.delta_t_minutes,
            res.delta_t.rho,
          ],
          indexes: [ssvcVal],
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
        ssvcVal,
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
  const ssvc = res.carver_v.ssvc_decision || res.carver_v.gov_cisa_ssvc_decision || "TRACK";
  const st = res.delta_t.status;
  const rightText = `${res.delta_t.delta_t_human} ${st} · SSVC ${ssvc} · MT:${res.mitigation_tempo.score}`;
  const rightEsc = escapeXml(rightText);
  const color = ssvc === "ACT" || ssvc === "IMMEDIATE" || st === "BEHIND"
    ? "#e05d44"
    : (ssvc === "ATTEND" || ssvc === "OUT-OF-CYCLE" || st === "CONTESTED" ? "#dfb317" : "#2ea043");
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

function generateCspNonce() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function hashLogRef(raw) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(raw || "")));
  return Array.from(new Uint8Array(digest).slice(0, 6), b => b.toString(16).padStart(2, "0")).join("");
}

function htmlResponse(html, hstsHeader, isHead = false) {
  const nonce = generateCspNonce();
  const body = String(html).replace("<script>", `<script nonce="${nonce}">`);
  return new Response(isHead ? null : body, {
    headers: {
      ...hstsHeader,
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "public, max-age=60",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
      "Content-Security-Policy":
        `default-src 'self'; script-src 'self' 'nonce-${nonce}' https://static.cloudflareinsights.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://cloudflareinsights.com; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`,
    },
  });
}

function renderPermalinkPage(entry, routePrefix) {
  const escHtml = escapeXml;
  const entryId = String(entry.entry_id || "");
  const isCve = entryId.startsWith("CVE-");
  const canonicalPath = `${routePrefix}/${encodeURIComponent(entryId)}`;
  const titleText = String(entry.title || entryId);
  const summaryText = String(entry.summary || titleText);
  const cwe = String(entry.cwe || "CWE-UNKNOWN");
  const cvssVer = String(entry.cvss_version || "3.1");
  const cvssBase = Number.isFinite(Number(entry.cvss_base)) ? Number(entry.cvss_base).toFixed(1) : "0.0";
  const cvssVec = String(entry.cvss_vector || "");
  const epssVal = entry.epss !== null && entry.epss !== undefined && Number.isFinite(Number(entry.epss))
    ? `${(Number(entry.epss) * 100).toFixed(2)}%`
    : "N/A";
  const inKev = Boolean(entry.in_kev);
  const ransomware = Boolean(entry.ransomware);
  const prodSsvc = String(entry.ssvc_prod || "TRACK");
  const prodOoda = String(entry.ooda_prod || "CONTESTED");
  const prodDt = String(entry.dt_prod_human || "—");
  const prodCarver = Number.isFinite(Number(entry.carver_prod)) ? `${Number(entry.carver_prod)}/30` : "—";
  const prodVec = String(entry.vector_prod || "—");
  const hvaSsvc = String(entry.ssvc_hva || "TRACK");
  const hvaOoda = String(entry.ooda_hva || "CONTESTED");
  const hvaDt = String(entry.dt_hva_human || "—");
  const hvaCarver = Number.isFinite(Number(entry.carver_hva)) ? `${Number(entry.carver_hva)}/30` : "—";

  const ogTitle = `${entryId} — Δt ${prodDt} (${prodSsvc}) | CVSS ${cvssBase}`;
  const ogDesc = `${titleText} | Legacy CVSS ${cvssBase} (EPSS ${epssVal}) vs Δt Prod MT:4 ${prodSsvc} (${prodDt}) & Federal HVA MT:2 ${hvaSsvc} (${hvaDt}).`.slice(0, 260);

  const triageParams = new URLSearchParams();
  if (isCve) triageParams.set("cve", entryId);
  if (cwe && cwe !== "CWE-UNKNOWN") triageParams.set("cwe", cwe);
  if (cvssVec) triageParams.set("cvss", cvssVec.startsWith("CBS:") ? cvssVec.slice(4) : cvssVec);
  const triageHref = `/triage?${triageParams.toString()}`;
  const jsonHref = `/api/v1/ledger/${encodeURIComponent(entryId)}`;

  const kevBadgeHtml = ransomware
    ? `<span class="badge-mini badge-kev">RANSOMWARE KEV</span>`
    : (inKev ? `<span class="badge-mini badge-kev">CISA KEV</span>` : "");

  const extraCss = `
  .perm-head { padding: 34px 0 22px; }
  .perm-panel { background: var(--bg-well); border: 1px solid var(--border); border-radius: 11px; padding: 16px 18px; font-family: var(--mono); }
  .perm-lbl { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 8px; }
  .perm-big { font-size: 24px; font-weight: 800; margin-bottom: 4px; }
  .perm-sub { font-size: 12px; color: var(--muted); word-break: break-word; }
`;

  const bodyHtml = `
<section class="perm-head">
  <div class="container">
    <div class="eyebrow"><a href="/ledger">← Back to 428k Historical Ledger</a></div>
    <div class="card">
      <h1 class="section-title" style="font-family:var(--mono);margin-bottom:10px;">${escHtml(entryId)}</h1>
      <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:14px;">
        <span class="badge-mini">CVSS ${escHtml(cvssVer)}: ${escHtml(cvssBase)}</span>
        <span class="badge-mini">${escHtml(cwe)}</span>
        <span class="badge-mini">EPSS: ${escHtml(epssVal)}</span>
        ${kevBadgeHtml}
      </div>
      <p style="font-size:16px;color:var(--text);font-weight:600;margin-bottom:8px;">${escHtml(titleText)}</p>
      <p style="font-size:14px;color:var(--text-2);margin-bottom:18px;">${escHtml(summaryText)}</p>
      <div style="display:flex;flex-wrap:wrap;gap:10px;">
        <a class="btn btn-primary" href="${escHtml(triageHref)}">Re-Score in Live Triage →</a>
        <a class="btn btn-secondary" href="${escHtml(jsonHref)}">View JSON Record</a>
      </div>
    </div>
  </div>
</section>
<section style="padding-bottom:32px;">
  <div class="container">
    <div class="card">
      <div class="card-title"><span>Legacy CVSS vs. Δt Operational Tempo (Dual-Posture Comparison)</span></div>
      <div class="grid-3">
        <div class="perm-panel">
          <div class="perm-lbl">Legacy Triage (CVSS / EPSS)</div>
          <div class="perm-big ${Number(cvssBase) >= 9 ? "BEHIND" : (Number(cvssBase) >= 7 ? "CONTESTED" : "INSIDE")}">CVSS ${escHtml(cvssBase)}</div>
          <div class="perm-sub">EPSS: ${escHtml(epssVal)}</div>
          <div class="perm-sub" style="margin-top:8px;">${escHtml(cvssVec || "N/A")}</div>
        </div>
        <div class="perm-panel">
          <div class="perm-lbl">Δt Prod Service (MT:4)</div>
          <div class="perm-big ${escHtml(prodSsvc)}">${escHtml(prodSsvc)}</div>
          <div class="perm-sub"><span class="${escHtml(prodOoda)}">${escHtml(prodDt)} · ${escHtml(prodOoda)}</span></div>
          <div class="perm-sub" style="margin-top:8px;">CARVER-V ${escHtml(prodCarver)}</div>
          <div class="perm-sub" style="margin-top:6px;color:#fde68a;">${escHtml(prodVec)}</div>
        </div>
        <div class="perm-panel">
          <div class="perm-lbl">Δt Federal HVA / Legacy (MT:2)</div>
          <div class="perm-big ${escHtml(hvaSsvc)}">${escHtml(hvaSsvc)}</div>
          <div class="perm-sub"><span class="${escHtml(hvaOoda)}">${escHtml(hvaDt)} · ${escHtml(hvaOoda)}</span></div>
          <div class="perm-sub" style="margin-top:8px;">CARVER-V ${escHtml(hvaCarver)}</div>
        </div>
      </div>
    </div>
  </div>
</section>`;

  return renderPage({
    activeNav: "ledger",
    title: `${ogTitle} — Δt Observatory`,
    description: ogDesc,
    canonicalPath,
    origin: "https://deltat.dev",
    extraCss,
    bodyHtml,
  });
}

async function resolvePermalinkEntry(entryId, env) {
  const row = await env.DB.prepare("SELECT * FROM historical_ledger WHERE entry_id = ?1").bind(entryId).first();
  if (row) return row;
  if (!CVE_STRICT_RE.test(entryId)) return null;
  const [adv, kev, epss] = await Promise.all([
    env.DB.prepare("SELECT * FROM advisories WHERE cve_id = ?1 OR id = ?1").bind(entryId).first(),
    env.DB.prepare("SELECT * FROM kev_catalog WHERE cve_id = ?1").bind(entryId).first(),
    env.DB.prepare("SELECT * FROM epss_scores WHERE cve_id = ?1").bind(entryId).first(),
  ]);
  if (!adv && !kev) return null;
  const cwe = adv?.cwe || "CWE-863";
  const cvssVec = adv?.cvss_vector || (adv?.base_score != null ? `CBS:${adv.base_score}` : "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N");
  const isRansom = String(kev?.ransomware_use || "").toLowerCase() === "known";
  const common = {
    repo: "local/target",
    cwe,
    cvss: cvssVec,
    in_kev: Boolean(kev),
    kev_ransomware: isRansom,
    epss: epss?.epss ?? null,
    exposure: "internet",
  };
  const [prodRes, hvaRes] = await Promise.all([
    runEdgeAssessment({ ...common, mission_tier: "prod", mt: 4 }, env),
    runEdgeAssessment({ ...common, mission_tier: "hvasset", mt: 2 }, env),
  ]);
  return {
    entry_id: entryId,
    year: parseInt(entryId.slice(4, 8), 10) || 2026,
    cwe,
    cvss_version: adv?.cvss_version || prodRes.cvss.version,
    cvss_base: adv?.base_score ?? prodRes.cvss.base_score,
    cvss_vector: cvssVec,
    epss: epss?.epss ?? 0,
    in_kev: kev ? 1 : 0,
    ransomware: isRansom ? 1 : 0,
    carver_prod: prodRes.carver_v.raw_total,
    vector_prod: prodRes.carver_v.vector,
    ssvc_prod: prodRes.carver_v.ssvc_decision,
    ooda_prod: prodRes.delta_t.status,
    dt_prod_human: prodRes.delta_t.delta_t_human,
    carver_hva: hvaRes.carver_v.raw_total,
    ssvc_hva: hvaRes.carver_v.ssvc_decision,
    ooda_hva: hvaRes.delta_t.status,
    dt_hva_human: hvaRes.delta_t.delta_t_human,
    title: kev?.vulnerability_name || adv?.summary || entryId,
    summary: adv?.summary || kev?.vulnerability_name || entryId,
  };
}

function renderSitemapXml(origin) {
  const base = escapeXml(origin.replace(/\/+$/, ""));
  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>${base}/</loc><priority>1.0</priority></url>
  <url><loc>${base}/triage</loc><priority>0.9</priority></url>
  <url><loc>${base}/ledger</loc><priority>0.9</priority></url>
  <url><loc>${base}/docs</loc><priority>0.8</priority></url>
</urlset>`;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.hostname.toLowerCase() === "www.deltat.dev") {
      const cleanPath = url.pathname.replace(/^\/{2,}/, "/");
      const target = `https://deltat.dev${cleanPath}${url.search}`;
      return new Response(null, {
        status: 301,
        headers: {
          Location: target,
          "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
          "Cache-Control": "public, max-age=3600",
        },
      });
    }
    const safeOrigin = normalizeSafeOrigin(url.origin);
    const isHead = request.method === "HEAD";
    const isGetOrHead = request.method === "GET" || isHead;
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
      // 1. Multi-Page Observatory Web UI (/, /triage, /ledger, /docs + assets & redirects)
      if (isGetOrHead) {
        if (path === "/") {
          return htmlResponse(renderHomePage(safeOrigin), hstsHeader, isHead);
        }
        if (path === "/triage" || path === "/triage/") {
          return htmlResponse(renderTriagePage(safeOrigin), hstsHeader, isHead);
        }
        if (path === "/ledger" || path === "/ledger/") {
          return htmlResponse(renderLedgerPage(safeOrigin), hstsHeader, isHead);
        }
        const permalinkMatch = path.match(/^\/(cve|ledger)\/([^/]+)$/);
        if (permalinkMatch) {
          const routeKind = permalinkMatch[1];
          const dec = safeDecodeParam(permalinkMatch[2]);
          if (!dec.ok) {
            return new Response(isHead ? null : "Malformed URL encoding", { status: 400, headers: { ...baseSecHeaders, "Content-Type": "text/plain; charset=utf-8" } });
          }
          const rawId = dec.value.trim();
          const normId = rawId.toUpperCase().startsWith("CVE-") ? rawId.toUpperCase() : rawId;
          const validCve = CVE_STRICT_RE.test(normId);
          const validVrt = VRT_PERMALINK_RE.test(normId);
          if ((routeKind === "cve" && !validCve) || (routeKind === "ledger" && !validCve && !validVrt)) {
            return new Response(isHead ? null : "Invalid CVE or VRT identifier", { status: 400, headers: { ...baseSecHeaders, "Content-Type": "text/plain; charset=utf-8" } });
          }
          const entry = await resolvePermalinkEntry(normId, env);
          if (!entry) {
            return new Response(isHead ? null : "Not found", { status: 404, headers: { ...baseSecHeaders, "Content-Type": "text/plain; charset=utf-8" } });
          }
          return htmlResponse(renderPermalinkPage(entry, `/${routeKind}`), hstsHeader, isHead);
        }
        if (path === "/docs" || path === "/docs/") {
          return htmlResponse(renderDocsPage(safeOrigin), hstsHeader, isHead);
        }
        if (path === "/playground" || path === "/playground/") {
          return new Response(null, { status: 302, headers: { ...baseSecHeaders, Location: `/triage${url.search}` } });
        }
        if (path === "/about" || path === "/about/") {
          return new Response(null, { status: 302, headers: { ...baseSecHeaders, Location: "/" } });
        }
        if (path === "/methodology" || path === "/methodology/") {
          return new Response(null, { status: 302, headers: { ...baseSecHeaders, Location: "/docs#math" } });
        }
        if (path === "/api" || path === "/api/" || path === "/api/v1" || path === "/api/v1/") {
          return new Response(null, { status: 302, headers: { ...baseSecHeaders, Location: "/docs#api" } });
        }
        if (/^\/_dt\/[a-z0-9_-]{1,32}\.gif$/i.test(path)) {
          return new Response(isHead ? null : PIXEL_1X1_GIF, {
            headers: {
              ...baseSecHeaders,
              "Content-Type": "image/gif",
              "Cache-Control": "no-store, no-cache, must-revalidate, private",
              Pragma: "no-cache",
              Expires: "0",
            },
          });
        }
        if (path === "/favicon.svg") {
          return new Response(isHead ? null : FAVICON_SVG, {
            headers: {
              ...baseSecHeaders,
              "Content-Type": "image/svg+xml; charset=utf-8",
              "Cache-Control": "public, max-age=86400",
              "Content-Security-Policy": "default-src 'none'; sandbox",
            },
          });
        }
        if (path === "/robots.txt") {
          return new Response(isHead ? null : `User-agent: *\nAllow: /\nSitemap: ${safeOrigin}/sitemap.xml\n`, {
            headers: {
              ...baseSecHeaders,
              "Content-Type": "text/plain; charset=utf-8",
              "Cache-Control": "public, max-age=3600",
            },
          });
        }
        if (path === "/sitemap.xml") {
          return new Response(isHead ? null : renderSitemapXml(safeOrigin), {
            headers: {
              ...baseSecHeaders,
              "Content-Type": "application/xml; charset=utf-8",
              "Cache-Control": "public, max-age=3600",
            },
          });
        }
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
          version: env.APP_VERSION || "0.4.5",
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
      if (badgeMatch && isGetOrHead) {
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
        let res;
        try {
          res = await runEdgeAssessment({
            repo: slug.slug,
            cve: parsedId.id,
            exposure: url.searchParams.get("exposure") || "internet",
            mission_tier: url.searchParams.get("mission_tier") || "prod",
          }, env);
        } catch (valErr) {
          return Response.json({ error: valErr instanceof Error ? valErr.message : "Invalid badge query parameter" }, { status: 400, headers: publicCors });
        }
        return new Response(isHead ? null : renderSvgBadge(res), {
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
        if (tag && !LEDGER_FILTER_TOKEN_RE.test(tag)) {
          return Response.json({ error: "Invalid tag filter" }, { status: 400, headers: publicCors });
        }
        if (family && !LEDGER_FILTER_TOKEN_RE.test(family)) {
          return Response.json({ error: "Invalid family filter" }, { status: 400, headers: publicCors });
        }
        if (ssvc && !ALLOWED_LEDGER_SSVC_DECISIONS.has(ssvc)) {
          return Response.json({ error: "Invalid ssvc filter (expected ACT, ATTEND, TRACK*, or TRACK)" }, { status: 400, headers: publicCors });
        }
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
        if (rawId.length > 140 || /[\x00-\x1f\x7f]/.test(rawId)) {
          return Response.json({ error: "Invalid ledger entry ID" }, { status: 400, headers: publicCors });
        }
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
          carver_v: { raw_total: carverRaw, ssvc_decision: ssvcDecision, gov_cisa_ssvc_decision: ssvcDecision },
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
          console.log(JSON.stringify({ message: "vault object stored", key_ref: await hashLogRef(objKey), size: putRes.size }));
          return Response.json({ ok: true, key: putRes.key, size: putRes.size, etag: putRes.etag }, { status: 201, headers: privateHeaders });
        }
        if (request.method === "DELETE") {
          await env.VAULT_BUCKET.delete(objKey);
          console.log(JSON.stringify({ message: "vault object deleted", key_ref: await hashLogRef(objKey) }));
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
