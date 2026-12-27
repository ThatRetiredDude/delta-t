# 02 — Time-Margin Math, CARVER-V & CISA SSVC Engine

[← Quickstart Guide](01-Quickstart-Guide.md) · [Back to Wiki Home](Home.md) · [Next: Fusion Center & BYO-LLM →](03-Fusion-Center-and-BYO-LLM.md)

## Table of Contents
- [2.1 Core Clock Equations ($\tau_D, \tau_A, \Delta t, \rho$)](#21-core-clock-equations)
- [2.2 EPSS Survival Hazard ($\lambda_{\text{day}}$) & 14-Day Guardrail Risk Reduction ($\eta = 0.80$)](#22-epss-survival-hazard--14-day-guardrail-risk-reduction)
- [2.3 Uncertainty Confidence Intervals (`[Δt_p10 .. Δt_p90]`) & Pre-Exploit Tempo Deficit](#23-uncertainty-confidence-intervals--pre-exploit-tempo-deficit)
- [2.4 The 7 Axes of `CARVER-V/MT` (`C`, `A`, `R`, `V`, `E`, `Rz`, `MT`)](#24-the-7-axes-of-carver-vmt)
- [2.5 Multi-Language AST Code Inspection & Anti-Gaming Invariants](#25-multi-language-ast-code-inspection--anti-gaming-invariants)
- [2.6 CVSS v3.0 / v3.1 / v4.0 (`EQ1–EQ6`) & Numeric `CBS` Modes](#26-cvss-v30--v31--v40-eq1eq6--numeric-cbs-modes)
- [2.7 207-CWE Guardrail Feasibility Catalog & 32 Bugcrowd VRT CLI Presets](#27-207-cwe-guardrail-feasibility-catalog--32-bugcrowd-vrt-cli-presets)
- [2.8 Official 36-Row 4-Factor CISA SSVC Decision Tree](#28-official-36-row-4-factor-cisa-ssvc-decision-tree)

---

## 2.1 Core Clock Equations

Legacy severity scores (`CVSS 0–10`) measure *static severity* while ignoring **clock speed**. `delta-t` models vulnerability response as a two-clock race in minutes:

$$\Delta t = \tau_A - \tau_D \qquad \rho = \frac{\tau_A}{\tau_D} \qquad \log_{10}(\rho) = \log_{10}(\tau_A) - \log_{10}(\tau_D)$$

### Defender Time Constant ($\tau_D$, Minutes to 80% Containment Guardrail)
Mapped deterministically from the target repository's **Mitigation Tempo (`MT:1–5`)**:

| `MT` Score | Tier Label | $\tau_D$ (Minutes) | Human Duration | Operational Meaning |
| :---: | :--- | :---: | :---: | :--- |
| **`MT:5`** | `AUTONOMOUS` | `15` | `15m` | Zero-human-gate containment (verified WAF rule, feature-flag kill switch, IAM clamp, secret rotation) |
| **`MT:4`** | `RAPID` | `240` | `4h` | Automated CI test execution + CD/canary hotfix pipeline |
| **`MT:3`** | `STANDARD` | `2,880` | `2d` (`48h`) | Standard human code review & engineering release cycle |
| **`MT:2`** | `HEAVY` | `14,400` | `10d` | Coordinated multi-service dependency bump or DB migration |
| **`MT:1`** | `ARCHITECTURAL` | `43,200` | `30d` | Protocol, firmware, memory-layout, or hardware redesign |

### Adversary Time Constant ($\tau_A$, Minutes to Reach & Weaponize)
Computed by log-linear interpolation over the Adversary Tempo composite $T_A \in [1.0, 5.0]$ derived from **`A` (Accessibility)**, **`V` (Vulnerability)**, and **`Rz` (Recognizability)**:

$$T_A = 0.45 \cdot V + 0.35 \cdot A + 0.20 \cdot Rz$$

| $T_A$ Anchor | $\tau_A$ (Minutes) | Human Duration | Threat-Velocity Overrides |
| :---: | :---: | :---: | :--- |
| `1.0` | `43,200` | `30d` | Air-gapped / high-complexity / non-discoverable |
| `2.0` | `14,400` | `10d` | Low-velocity or high-privilege internal path |
| `3.0` | `2,880` | `48h` | Standard weaponization window |
| `4.0` | `240` | `4h` | Fast PoC / scanner-exposed endpoint |
| `5.0` | `60` | `1h` | Active **CISA KEV** (`A >= 4`) compresses further to **`30m`**; confirmed **KEV Ransomware** (`A >= 4`) compresses to **`15m`** |

### OODA Loop Dominance Regimes ($\rho = \tau_A / \tau_D$)
- **`INSIDE` ($\rho \ge 1.50\times$):** Defender lands an 80% containment guardrail comfortably inside the adversary's exploit cycle.
- **`CONTESTED` ($0.67\times \le \rho < 1.50\times$):** Clock parity — trigger emergency containment guardrail immediately before adversary weaponization pulls ahead.
- **`BEHIND` ($\rho < 0.67\times$):** Adversary operates inside the defender's OODA loop — standard 14-day patch queues will be overrun.

---

## 2.2 EPSS Survival Hazard & 14-Day Guardrail Risk Reduction

FIRST.org **EPSS** estimates the 30-day (`43,200`-minute) probability of wild exploitation $P_{30\text{d}} = \text{EPSS}$. Assuming an exponential survival process over the 30-day horizon:

$$\lambda_{\text{min}} = \frac{-\ln(1 - \text{EPSS})}{43200}, \qquad \lambda_{\text{day}} = 1440 \cdot \lambda_{\text{min}} = \frac{-\ln(1 - \text{EPSS})}{30}$$

Over CISA BOD 22-01's 14-day (`20,160`-minute) remediation window $T = 20160$:
1. **Unmitigated 14-Day Breach Probability** (waiting for a slow 100% source-code patch):
   $$P_{\text{unmit}}(14\text{d}) = 1 - e^{-\lambda_{\text{min}} \cdot T}$$
2. **Guarded 14-Day Breach Probability** (deploying an $\eta = 0.80$ containment guardrail at $t_g = \min(\tau_D, T)$, cutting residual hazard to $(1 - \eta)\lambda_{\text{min}} = 0.20\lambda_{\text{min}}$):
   $$P_{\text{guarded}}(14\text{d}) = 1 - \exp\!\Big(-\lambda_{\text{min}} \cdot t_g - (1 - \eta)\lambda_{\text{min}} \cdot (T - t_g)\Big)$$
3. **Relative 14-Day Risk Reduction:**
   $$\text{RiskDrop}_{14\text{d}} = \frac{P_{\text{unmit}}(14\text{d}) - P_{\text{guarded}}(14\text{d})}{P_{\text{unmit}}(14\text{d})}$$

---

## 2.3 Uncertainty Confidence Intervals & Pre-Exploit Tempo Deficit

- **Confidence Bounds (`[Δt_p10 .. Δt_p90]`):** Scales clock uncertainty automatically by repository telemetry confidence (`high`: $1.35\times$, `medium`: $1.75\times$, `low`: $2.25\times$):
  $$\Delta t_{p10} = \frac{\tau_A}{u} - (\tau_D \cdot u) \quad (\text{pessimistic}), \qquad \Delta t_{p90} = (\tau_A \cdot u) - \frac{\tau_D}{u} \quad (\text{optimistic})$$
- **Pre-Exploit Tempo Deficit (`pre_exploit_tempo_deficit`):** Flags repositories that score `CISA SSVC: TRACK` *today* purely because `Exploitation = none`, yet have `MT <= 2` (`10d–30d` rebuild lag), `A >= 4` (network reachable), and `technical_impact == "total"` or `mission_wellbeing == "high"` — warning engineering leads that the moment a public PoC drops, $\rho$ collapses below $0.25\times$ (`BEHIND`).

---

## 2.4 The 7 Axes of `CARVER-V/MT`

Adapted from U.S. Special Operations (`FM 34-36`) and DHS infrastructure targeting into a deterministic software matrix (`CARVER-V:1.0/C:c/A:a/R:r/V:v/E:e/Rz:rz/MT:mt`):

1. **`C` — Criticality (`1–5`):** Mission tier (`hvasset` → `5`, `prod` → `3+`, `sandbox` → `1` unless holding real `secrets-pii`), AST-verified crown jewels (`auth`, `kms`, `billing`, `iam`, `pii`), physical/safety impact (`CVSS v4.0 S:P / MSI:S / MSA:S`), and verified package registry adoption.
2. **`A` — Accessibility (`1–5`):** Attack surface reachability from CVSS `AV` (`N/A/L/P`), `PR`, `UI`, runtime `--exposure`, and dependency import reachability (`devDependency`-only drops to `A <= 2`). **Hard invariant:** `AV:L` and `AV:P` are capped at `A <= 3` even on `--exposure internet` hosts.
3. **`R` — Recuperability (`1–5`, where `5` = hardest to recover / irreversible):** Burned signing keys, credential/PII exfiltration, supply-chain backdoors (`CWE-506`), or `CVSS v4.0 R:I` → `5`; pure stateless Availability DoS (`C:N/I:N/A:H`, ReDoS `CWE-1333`) → `1–2`.
4. **`V` — Vulnerability / Weaponization Velocity (`1–5`):** CWE weaponization prior, `AC`/`AT`/`AU`, live **CISA KEV** (`5`), **KEV Ransomware** (`5`), **EPSS** (`>= 0.50` or `>= 95th` percentile → `+2`; `< 0.01` without KEV/PoC → `-1` dampening), and PoC evidence.
5. **`E` — Effect / Blast Radius (`1–5`):** Archetype-aware (`service` uses mission tier + data sensitivity; `library` uses 30-day PyPI/npm/crates.io downloads + clones/forks), cross-boundary scope change (`S:C` / `SC,SI,SA:H`), and safety impact.
6. **`Rz` — Recognizability (`1–5`):** Scanner/LLM discoverability prior, repository visibility (`public` `+1`, `private` `-1`, `unknown` `0`), KEV/PoC threat-feed indexing (`5`), and clone/view traffic.
7. **`MT` — Mitigation Tempo (`1–5`):** Base `2`, lifted by AST-verified automated tests (`+1`), CI workflows executing real test runners (`+1`), CD deploy pipelines, recent release warmth, and **CWE-compatible** verified containment guardrails (`edge-waf`, `gateway-auth`, `feature-flag`, `iam-egress`, `secret-rotation`, `app-middleware`, `rate-limit`) — capped when a CWE is `code-rebuild-only` (`MT <= 4`, or `MT <= 3` without automated CI tests).

---

## 2.5 Multi-Language AST Code Inspection & Anti-Gaming Invariants

`src/delta_t/code_inspector.py` inspects **Python (via `ast`), JavaScript/TypeScript, Go, Rust, Ruby, Java, C#, PHP, Swift, GitHub Actions, YAML/K8s/Ingress, Terraform HCL, and Cloudflare Wrangler configs** while defeating adversarial repo spoofing:
- **Zero String-Literal / Comment Spoofing:** Mentioning `"waf"`, `"stripe"`, or `"kms"` inside comments, docs, or string constants cannot inflate Crown Jewels (`C`) or Guardrails (`MT`).
- **Stub-Test Rejection:** Empty `def test_ok(): assert True` decoy files are rejected by Python AST inspection (`RT2-05`).
- **CI Execution Verification:** `.github/workflows/*.yml` only earns `MT-CI-TESTS` when `run:` steps invoke real test runners (`pytest`, `unittest`, `cargo test`, `go test`, `npm test`, `vitest`, `jest`), never `echo "tests passed"`.
- **Zero Meme-Star Inflation:** A `0`-star private Federal HVA (`hvasset`) deterministically outranks a `50,000`-star meme/sandbox repo.
- **Symlink & Subpath Confinement:** `--path` rejects `..` traversal and out-of-tree symlinks (`RT-06`).

---

## 2.6 CVSS v3.0 / v3.1 / v4.0 (`EQ1–EQ6`) & Numeric `CBS` Modes

- **CVSS v3.0 & v3.1:** Exact FIRST.org Base, Temporal (`E`/`RL`/`RC`), and Environmental (`CR`/`IR`/`AR`/`M*`) equations, including decimal-exact v3.0 `Roundup` without IEEE-754 float overshoot (`SA2-01`).
- **CVSS v4.0:** Full 32-metric parser (`Base` + `Threat E` + `Environmental` + `Supplemental S/AU/R/V/RE/U`) using FIRST.org's exact `EQ1–EQ6` MacroVector lookup and max-severity distance interpolation (`src/delta_t/cvss4_tables.py`).
- **Numeric-Only CVSS Base Score (`CBS`, e.g. `--cvss 8.8` or legacy CVSS v2.0 scores):** Never fabricates unknown `AV`/`C`/`I`/`A` vector letters (`metrics_known = False`). Supports three `--mt-overlay-mode` formats:
  - `hybrid` (default): `standalone_cvss_with_mt = null`, `mt_overlay = "CBS:8.8/MT:4"`
  - `prefix`: `"CBS:8.8/MT:4"`
  - `compat`: `"CVSS:3.1/CBS:8.8/MT:4"` (version controlled via `--cvss-version`)

---

## 2.7 207-CWE Guardrail Feasibility Catalog & 32 Bugcrowd VRT CLI Presets

- **`207` Leaf CWEs (`src/delta_t/cwe.py`):** Hand-authored domain priors covering **`96.78%`** of explicit CWE tags in the 2017–2026 NVD census. Four CARVER-V axes (`R`, `V`, `E`, `Rz`) initialize from this table before CVSS, threat-intel, and context adjustments. Abstract MITRE umbrella Pillars (`CWE-707`, `CWE-1286`, `CWE-310`) are intentionally excluded (`RT-12`). Every CWE declares explicit compatible guardrail classes (`edge-waf`, `gateway-auth`, `feature-flag`, `iam-egress`, `secret-rotation`, `app-middleware`, `rate-limit`, or `code-rebuild-only`).
- **`32` Built-In Bugcrowd VRT CLI Presets (`src/delta_t/vrt.py`):** Ships `5` priority tiers (`P1`–`P5`) plus `27` specific VRT classes and short aliases (`idor`, `sqli`, `ssrf`, `rce`, `xxe`, `cswsh`, `jwt_alg_none`, etc.) mapped to baseline CWE + CVSS vectors. *(The `deltat.dev` historical ledger separately indexes all `254` official Bugcrowd VRT taxonomy leaves.)*

---

## 2.8 Official 36-Row 4-Factor CISA SSVC Decision Tree

`delta-t` implements the exact 36-row **CISA SSVC Coordinator/Federal Decision Tree (`cisa_coordinator_2_0_3`)** over four factors:
1. **`exploitation`:** `"active"` (`in_kev` or `CVSS E:A/H/F`) · `"poc"` (`has_poc`, `CVSS E:P`, `EPSS >= 0.30`, or LLM-verified exploit chain) · `"none"`
2. **`automatable`:** `"yes"` (`A == 5` and `V >= 4` and not `CVSS v4.0 AU:N`, or `AU:Y` with `A >= 4`) · `"no"`
3. **`technical_impact`:** `"total"` (High Confidentiality + High Integrity, or Scope Changed + High Integrity, or Safety impact, or `CBS >= 9.0` on non-DoS CWE) · `"partial"`
4. **`mission_wellbeing`:** `"high"` (`hvasset`, safety impact, or `max(C, E) == 5`) · `"medium"` (`max(C, E) >= 3`) · `"low"` (`max(C, E) <= 2` or non-safety `sandbox`)

Outcomes map cleanly to operational SLAs: **`ACT`** (Immediate `< 24h` / BOD 22-01 emergency) → **`ATTEND`** (`< 72h`–`14d` out-of-cycle) → **`TRACK*`** (Close threat-feed watch / prioritized sprint) → **`TRACK`** (Standard patch lifecycle).
