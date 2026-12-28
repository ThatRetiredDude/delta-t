# 02 — Time-Margin Math, CARVER-V & CISA SSVC Engine

[← Quickstart Guide](01-Quickstart-Guide.md) · [Back to Wiki Home](Home.md) · [Next: Fusion Center & BYO-LLM →](03-Fusion-Center-and-BYO-LLM.md)

## Table of Contents
- [2.1 Core Clock Equations ($\tau_D, \tau_A, \Delta t, \rho$)](#21-core-clock-equations)
- [2.2 Constant-Hazard EPSS Exploitation-Activity Prior ($\lambda_{\text{day}}$) & Modeled Exposure Reduction ($\eta = 0.80$)](#22-constant-hazard-epss-exploitation-activity-prior--modeled-exposure-reduction)
- [2.3 Deterministic Sensitivity Bands (`tempo_band`) & Pre-Exploit Tempo Deficit](#23-deterministic-sensitivity-bands-tempo_band--pre-exploit-tempo-deficit)
- [2.4 The 7 Axes of `CARVER-V/MT` (`C`, `A`, `R`, `V`, `E`, `Rz`, `MT`)](#24-the-7-axes-of-carver-vmt)
- [2.5 Multi-Language AST Code Inspection & Anti-Gaming Invariants](#25-multi-language-ast-code-inspection--anti-gaming-invariants)
- [2.6 CVSS v3.0 / v3.1 / v4.0 (`EQ1–EQ6`) & Numeric `CBS` Modes](#26-cvss-v30--v31--v40-eq1eq6--numeric-cbs-modes)
- [2.7 207-CWE Guardrail Feasibility Catalog & 32 Bugcrowd VRT CLI Presets](#27-207-cwe-guardrail-feasibility-catalog--32-bugcrowd-vrt-cli-presets)
- [2.8 Vendored SSVC Trees (36-Row CISA Coordinator & 72-Row CERT/CC Deployer)](#28-vendored-ssvc-trees-36-row-cisa-coordinator--72-row-certcc-deployer)

---

## 2.1 Core Clock Equations

Legacy severity scores (`CVSS 0–10`) measure *static severity* while ignoring **clock speed**. `delta-t` models vulnerability response as a two-clock race in minutes:

$$\Delta t = \tau_A - \tau_D \qquad \rho = \frac{\tau_A}{\tau_D} \qquad \log_{10}(\rho) = \log_{10}(\tau_A) - \log_{10}(\tau_D)$$

### Defender Time Constant ($\tau_D$, Minutes to 80% Containment Guardrail), 5-Tier `mt_evidence_level` & `evidence_provenance`
Mapped deterministically from the target repository's **Mitigation Tempo (`MT:1–5`)** (hand-authored ordinal anchors; customizable per organization via explicit `--config <path>` `.delta-t.toml` — loaded via descriptor-safe `O_NOFOLLOW` + `fstat` regular-file/size checks, **never** auto-loaded from untrusted scanned repos — or `--tau-d-minutes >= 1.0`, with explicit CLI flags always overriding `--config`):

| `MT` Score | Tier Label | Default $\tau_D$ (Minutes) | Human Duration | Operational Meaning |
| :---: | :--- | :---: | :---: | :--- |
| **`MT:5`** | `AUTONOMOUS` | `15` | `15m` | Zero-human-gate containment (verified WAF rule, feature-flag kill switch, IAM clamp, secret rotation) |
| **`MT:4`** | `RAPID` | `240` | `4h` | Automated CI test execution + CD/canary hotfix pipeline |
| **`MT:3`** | `STANDARD` | `2,880` | `2d` (`48h`) | Standard human code review & engineering release cycle |
| **`MT:2`** | `HEAVY` | `14,400` | `10d` | Coordinated multi-service dependency bump or DB migration |
| **`MT:1`** | `ARCHITECTURAL` | `43,200` | `30d` | Protocol, firmware, memory-layout, or hardware redesign |

Every assessment reports **`mt_evidence_level`** (`standalone_mitigation_tempo.evidence_level`) using the exact canonical 5-tier vocabulary **`static`** → **`configured`** → **`tested`** → **`operational-measured`** → **`effectiveness-verified`**, paired with explicit **`evidence_provenance`** (`standalone_mitigation_tempo.evidence_provenance`: **`static_analysis`** | **`operator_asserted`**):
- `static` (`evidence_provenance = "static_analysis"`) — Default ordinal anchors or pure static repo/AST/CI/guardrail inspection (static inspection alone always caps at `static`).
- `configured` (`evidence_provenance = "operator_asserted"`) — Operator confirmed a guardrail (`--waf`) or supplied an unreferenced `--tau-d-minutes` / `tau_d_ladder` override.
- `tested` (`evidence_provenance = "operator_asserted"`) — Operator explicitly declared tested guardrail deployment/failover (`--mt-evidence-level tested`).
- `operational-measured` (`evidence_provenance = "operator_asserted"`) — Operator-supplied measured org latency (`--tau-d-minutes >= 1.0` or explicit `--config` `tau_d_ladder`) backed by `--mt-evidence-ref`.
- `effectiveness-verified` (`evidence_provenance = "operator_asserted"`) — Operator-supplied measured org latency **plus** explicit `--eta` (not the default `0.80` fallback) **and** non-empty `--mt-evidence-ref` (fails closed if either is omitted).

*(All elevated tiers above `static` are **operator-asserted** declarations — `delta-t` records and structurally validates them, but does not independently verify external runtime telemetry or production containment efficacy.)*

### Adversary Time Constant ($\tau_A$, Ordinal Anchors)
Computed by log-linear interpolation over the Adversary Tempo index $T_A \in [1.0, 5.0]$ derived equally from **`A` (Accessibility)**, **`V` (Vulnerability)**, and **`Rz` (Recognizability)** (yielding `18` discrete $\tau_A$ values and `86` discrete $\Delta t$ margins with threat-intel caps; `14` / `67` without overrides — hand-authored ordinal operational anchors, not fitted attacker stopwatches):

$$T_A = \frac{A + V + Rz}{3}$$

| $T_A$ Anchor | $\tau_A$ (Minutes) | Human Duration | Threat-Velocity Overrides |
| :---: | :---: | :---: | :--- |
| `1.0` | `43,200` | `30d` | Air-gapped / high-complexity / non-discoverable |
| `2.0` | `14,400` | `10d` | Low-velocity or high-privilege internal path |
| `3.0` | `2,880` | `48h` | Standard weaponization window |
| `4.0` | `240` | `4h` | Fast PoC / scanner-exposed endpoint |
| `5.0` | `60` | `1h` | Active **CISA KEV** (`A >= 4`) compresses further to **`30m`**; confirmed **KEV Ransomware** (`A >= 4`) compresses to **`15m`** (`30m` for `A = 3`); **`--contact-observed`** (even on blocked/unsuccessful attempts) compresses to **`15m`** (`A >= 4`), **`30m`** (`A = 3`), or **`60m`** (`A <= 2`), preserving the exact `18 τ_A / 86 Δt` cardinality (see [Chapter 00](00-Doctrine-Assumptions-and-OODA-Clock.md)) |

### OODA Loop Dominance Regimes ($\rho = \tau_A / \tau_D$) & `--fail-on-tempo` Safety Floor
- **`INSIDE` ($\rho \ge 1.50\times$):** Defender lands an 80% containment guardrail comfortably inside the adversary's exploit cycle.
- **`CONTESTED` ($0.67\times \le \rho < 1.50\times$):** Clock parity — trigger emergency containment guardrail immediately before adversary weaponization pulls ahead.
- **`BEHIND` ($\rho < 0.67\times$):** Adversary operates inside the defender's OODA loop — standard 14-day patch queues will be overrun.
- **CI Tempo Gate Static-Evidence Floor (`--fail-on-tempo` / `--allow-static-tempo-gate`):** When evaluating `--fail-on-tempo BEHIND|CONTESTED`, if `mt_evidence_level == "static"` (`evidence_provenance == "static_analysis"`), effective $\tau_D$ is floored at **`MT:3` (`2,880m` / `48h`)** so unverified static repo files cannot elevate `MT` to `4`–`5` and bypass CI tempo gates. Satisfy the gate via operator confirmation (`--waf`, `--tau-d-minutes`, or explicit `--config`), or pass `--allow-static-tempo-gate` to opt into trusting static-only `MT:4`–`5`.

---

## 2.2 Constant-Hazard EPSS Exploitation-Activity Prior & Modeled Exposure Reduction

FIRST.org **EPSS** estimates the 30-day (`43,200`-minute) population-level probability of *observed wild exploitation activity* $P_{30\text{d}} = \text{EPSS}$ (not an asset-specific breach probability). Assuming a constant-hazard exponential process over 30 days:

$$\lambda_{\text{min}} = \frac{-\ln(1 - \text{EPSS})}{43200}, \qquad \lambda_{\text{day}} = 1440 \cdot \lambda_{\text{min}} = \frac{-\ln(1 - \text{EPSS})}{30}$$

Over CISA BOD 22-01's 14-day (`20,160`-minute) remediation window $T = 20160$ (where $\eta \in [0, 1]$, default assumed `0.80` or explicit `--eta`, is the **fractional post-guardrail hazard reduction factor** applied for $t > \tau_D$ so residual hazard is $(1 - \eta)\lambda_{\min}$):
1. **Unmitigated 14-Day Exploitation-Activity Prior (`p_exploitation_activity_14d_unmitigated`):**
   $$P_{\text{unmit}}(14\text{d}) = 1 - e^{-\lambda_{\text{min}} \cdot T}$$
2. **Guarded 14-Day Exploitation-Activity Prior (`p_exploitation_activity_14d_guarded`)** (deploying an assumed $\eta = 0.80$ containment guardrail at $t_g = \min(\tau_D, T)$, cutting residual modeled hazard to $(1 - \eta)\lambda_{\text{min}} = 0.20\lambda_{\text{min}}$):
   $$P_{\text{guarded}}(14\text{d}) = 1 - \exp\!\Big(-\lambda_{\text{min}} \cdot t_g - (1 - \eta)\lambda_{\text{min}} \cdot (T - t_g)\Big)$$
3. **Modeled 14-Day Exposure Reduction (`modeled_14d_exposure_reduction`):**
   $$\text{ExposureDrop}_{14\text{d}} = \frac{P_{\text{unmit}}(14\text{d}) - P_{\text{guarded}}(14\text{d})}{P_{\text{unmit}}(14\text{d})}$$

*(Per FIRST.org, EPSS measures wild exploitation activity across populations rather than asset-specific successful compromise; for air-gapped assets `A = 1`, treat these outputs strictly as a conservative upper bound.)*

---

## 2.3 Deterministic Sensitivity Bands (`tempo_band`) & Pre-Exploit Tempo Deficit

- **Telemetry-Completeness Sensitivity Band (`tempo_band_min_minutes`, `tempo_band_max_minutes`, `tempo_band_human`):** Deterministic sensitivity spread around $\tau_A$ and $\tau_D$ scaled by `telemetry_confidence` (`high`: $\pm 25\%$, `medium`: $\pm 40\%$, `low`: $\pm 60\%$) — NOT a statistically calibrated 10th/90th percentile interval:
  $$\Delta t_{\min} = \tau_A (1 - s) - \tau_D (1 + s), \qquad \Delta t_{\max} = \tau_A (1 + s) - \tau_D (1 - s), \qquad s \in \{0.25, 0.40, 0.60\}$$
- **Pre-Exploit Tempo Deficit (`pre_exploit_tempo_deficit` & `readiness_advisory`):** SSVC remains the single primary remediation action. When a reachable non-sandbox repository ($A \ge 4, C \ge 3$) scores `SSVC: TRACK`/`TRACK*` *today* purely because `Exploitation = none`, yet its defender tempo is severely overrun ($\rho \le 0.25\times$, `BEHIND`), `delta-t` emits a separate secondary `readiness_advisory` warning engineering leads to pre-stage a containment guardrail before PoC weaponization.

---

## 2.4 The 7 Axes of `CARVER-V/MT`

Adapted from U.S. Special Operations (`FM 34-36`) and DHS infrastructure targeting into a deterministic software matrix (`CARVER-V:1.0/C:c/A:a/R:r/V:v/E:e/Rz:rz/MT:mt`):

1. **`C` — Criticality (`1–5`):** Mission tier (`hvasset` → `5`, `prod` → `4`, `internal` → `3`, `sandbox` → `1` or `cap=2` when holding `secrets-pii`), AST-verified crown jewels (`auth`, `kms`, `billing`, `iam`, `pii`), physical/safety impact (`CVSS v4.0 S:P / MSI:S / MSA:S` → `5`), sample/cookbook repo dampening (`C-SAMPLE-REPO-DAMPEN`, `cap=3` when `mission_tier=auto`), and verified package registry adoption (`>= 50k` → `floor=4`, `>= 1M` → `floor=5`).
2. **`A` — Accessibility (`1–5`):** Attack surface reachability from CVSS `AV` (`N:5 / A:3 / L:2 / P:1`), `PR`, `UI`, runtime `--exposure`, and dependency import reachability (`devDependency`-only drops to `A <= 2`, unimported runtime deps drop `-1` capped at `<= 3`). **Hard invariant:** `--exposure internet` NEVER promotes `AV:L` above `A <= 2`, `AV:P` above `A = 1`, or `AV:A` above `A <= 3`, and never overrides CVSS `PR`/`UI` barriers.
3. **`R` — Recuperability (`1–5`, where `5` = hardest to recover / irreversible):** Burned signing keys, credential/PII exfiltration (`C:H + I:H` or `secrets-pii`), supply-chain backdoors (`CWE-506`), or `CVSS v4.0 R:I` → `5`; `C:H` alone → `floor=4`; pure stateless Availability DoS (`C:N/I:N/A:H`, ReDoS `CWE-1333`) or `R:A` → `cap=2`.
4. **`V` — Vulnerability / Weaponization Velocity (`1–5`):** CWE weaponization prior, `AC:H`/`AT:P` (`-1`), `CVSS v4.0 AU:Y` (`floor=5`) / `AU:N` (`-1`), live **CISA KEV** (`5`), **KEV Ransomware** (`5`), **`--contact-observed`** (`5`), **EPSS** (`>= 0.50` → `floor=5`; `>= 0.15` or `>= 95th` percentile & `>= 0.03` → `floor=4`; `< 0.01` without KEV/PoC/contact → `-1` dampening), and PoC evidence (`floor=3/4/5`).
5. **`E` — Effect / Blast Radius (`1–5`):** Archetype-aware (`service` uses mission tier + data sensitivity; `library` uses 30-day PyPI/npm/crates.io downloads `>= 1M -> 5` / `>= 50k -> 4`, while unverified forks/clones cap at `<= 4`), cross-boundary scope change (`S:C` w/ High CIA or `SC/SI/SA:H` → `floor=5`), and safety impact (`5`).
6. **`Rz` — Recognizability (`1–5`):** Scanner/LLM discoverability prior, repository visibility (`public` → `floor=4`, high public traffic/downloads → `5`; `private` → `-1`; `unknown` offline → `0`), and KEV / ransomware / `--contact-observed` / high EPSS (`>= 0.30`) indexing (`5`).
7. **`MT` — Mitigation Tempo (`1–5`):** Base `2`, lifted by CI workflows executing real test runners (`+1`), AST-/comment-stripped verified automated tests (`+1`), and **CWE-compatible** verified containment guardrails (`edge-waf`, `gateway-auth`, `feature-flag`, `iam-egress`, `secret-rotation`, `app-middleware`, `rate-limit`, `+1`), with dormant `> 180d` repos penalized (`-1`). Memory-safety CWEs without explicit `--waf`, `code-rebuild-only` CWEs without a verified compatible guardrail, and `CVSS v4.0 RE:H` cap at `MT <= 3`.

---

## 2.5 Multi-Language AST Code Inspection & Anti-Gaming Invariants

`src/delta_t/code_inspector/` inspects **Python (via `ast`), JavaScript/TypeScript, Go, Rust, Ruby, Java, C#, PHP, Swift, GitHub Actions, YAML/K8s/Ingress, Terraform HCL, and Cloudflare Wrangler configs** while defeating adversarial repo spoofing:
- **Zero String-Literal / Comment Spoofing:** Mentioning `"waf"`, `"stripe"`, or `"kms"` inside comments, docs, or string constants cannot inflate Crown Jewels (`C`) or Guardrails (`MT`).
- **Stub-Test Rejection:** Empty `pass` / `...` / docstring-only / `assert True` decoy tests are rejected by Python AST inspection (`RT2-05`) and comment-/string-stripped non-empty test-body checks across JS/TS/Go/Rust/JVM.
- **Sample / Cookbook Dampening (`C-SAMPLE-REPO-DAMPEN`):** Tutorial, example, demo, and cookbook repositories are automatically dampened to `C <= 3` when `mission_tier=auto` (override with `--mission-tier prod|hvasset`).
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

## 2.8 Vendored SSVC Trees (36-Row CISA Coordinator & 72-Row CERT/CC Deployer)

`delta-t` ships two authentic decision tables vendored directly from the MIT (SEI)-licensed `CERTCC/SSVC/data/json/decision_tables/` corpus (commit `d65fa668eb51c63a090b2b2c4dfa975338b2475a`), cell-for-cell verified in CI:

1. **CISA Coordinator / Federal Tree (`--ssvc-role coordinator`, default — 36 rows, `cisa_coordinator_2_0_3`):**
   - Factors: `exploitation` (`active` | `poc` | `none`), `automatable` (`yes` | `no`), `technical_impact` (`total` | `partial`), `mission_wellbeing` (`high` | `medium` | `low`).
   - Outcomes: **`ACT`** → **`ATTEND`** → **`TRACK*`** → **`TRACK`**.
2. **CERT/CC Deployer Patch Application Priority (`--ssvc-role deployer` — 72 rows `certcc_deployer_1_0_0` + 16-row `certcc_human_impact_1_0_0`):**
   - Factors: `exploitation`, `exposure` (`small` | `controlled` | `open`, via `--ssvc-exposure`, else explicit `--exposure` without CVSS `AV:L`/`AV:A` silently downgrading an internet host, else CVSS `AV` when `--exposure auto`), `automatable`, and composite `human_impact` (`low` | `medium` | `high` | `very high`) derived fail-closed from `safety_impact` (`--safety-impact` / CVSS v4.0 safety) × `mission_impact` (`--mission-impact` `auto|degraded|mef_support_crippled|mef_failure|mission_failure`, else `--mission-tier`, else CARVER `C`). Passing `--strict-ssvc` fails closed when Deployer `safety_impact` or `mission_impact` is left unverified.
   - Outcomes: **`IMMEDIATE`** → **`OUT-OF-CYCLE`** → **`SCHEDULED`** → **`DEFER`** (emitted under role-neutral `carver_v.ssvc_decision` with `gov_cisa_ssvc_decision: null`, per-factor `input_provenance`, and cross-mapped with `ACT`/`ATTEND`/`TRACK*`/`TRACK` in `--fail-on` gates; see `SPEC.md §6.1–§6.4`).
