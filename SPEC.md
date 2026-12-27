# Δt / CARVER-V/MT Specification (`v1.1-draft`, pre-release `0.4.4`)

**Status:** Pre-Beta Draft Specification (`carver-v/1.1-draft`)
**Author:** ThatRetiredDude
**License:** Apache-2.0 (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE))
**Reference Implementation:** `delta-t` (`0.4.4`, zero-dependency Python stdlib)
**Operational Doctrine & Assumptions:** [`DOCTRINE.md`](DOCTRINE.md)
**JSON Schema:** [`schemas/carver-v-1.0.schema.json`](schemas/carver-v-1.0.schema.json) (`schema_version = "carver-v/1.1-draft"`)

---

## 1. Purpose & Scope

Static vulnerability severity frameworks (`CVSS` + `CWE`) score flaws in a laboratory vacuum. They omit target mission criticality, irreversibility of compromise, downstream supply-chain fan-out, and—most critically—whether the defender can ship an **80% containment guardrail** faster than an automated adversary can discover and exploit the flaw.

**`Δt` (`delta-t`)** formalizes two interoperable layers:

1. **Standalone Mitigation Tempo (`MT`) Overlay:** A drop-in `/MT:<1-5>` suffix compatible with existing `CVSS:3.0`, `CVSS:3.1`, and `CVSS:4.0` vectors (and numeric-only `CBS` scores) for compliance-bound organizations.
2. **Full `CARVER-V/MT` + `Δt` Operational Scoring Engine:** A deterministic 6-axis DHS/SOF **CARVER** target-acquisition matrix paired with a unified clock-time OODA model ($\tau_D, \tau_A, \Delta t, \rho, \lambda_A, \eta$) and two vendored, cell-for-cell verified SSVC decision trees: the 36-row **CISA Coordinator/Federal Decision Tree** (`cisa_coordinator_2_0_3`) and the 72-row **CERT/CC Deployer Patch Application Priority Tree** (`certcc_deployer_1_0_0`) paired with the 16-row **CERT/CC Human Impact** composite (`certcc_human_impact_1_0_0`).

---

## 2. Wire-Format ABNF Grammars (Pure ASCII)

Machine-readable vectors MUST remain strictly ASCII so existing NVD, JSON, SARIF, and SIEM parsers never break on Unicode glyphs (`Δ`, `τ`, `ρ`, `λ`, `η` are reserved for human displays and documentation).

### 2.1 Full `CARVER-V/MT` Vector
```abnf
carver-v-vector = "CARVER-V:1.0"
                  "/C:"  axis-score
                  "/A:"  axis-score
                  "/R:"  axis-score
                  "/V:"  axis-score
                  "/E:"  axis-score
                  "/Rz:" axis-score
                  "/MT:" axis-score

axis-score      = "1" / "2" / "3" / "4" / "5"
```

Example:
```text
CARVER-V:1.0/C:5/A:5/R:5/V:5/E:5/Rz:5/MT:5
```

### 2.2 Standalone `MT` Overlay on CVSS
When a full CVSS vector string is present (from user input, NVD v2, or GHSA), the exact CVSS version MUST be preserved and `/MT:<1-5>` appended idempotently (replacing any pre-existing `/MT:*` token):
```abnf
cvss-mt-vector  = ( cvss30-vector / cvss31-vector / cvss40-vector ) "/MT:" axis-score
```
Examples:
```text
CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MT:4
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MT:5
CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y/MT:5
```

### 2.3 Numeric-Only CVSS Base Score (`CBS`) Overlay Modes
When a caller supplies only a bare numeric score (`0.0`–`10.0`) with no CVSS vector string, inventing metrics inside the `CVSS:3.1/` namespace violates FIRST.org's ABNF grammar and guesses the CVSS version. Implementations MUST support three explicit modes via `--mt-overlay-mode` using the collision-free **`CBS`** (*CVSS Base Score*) acronym:

| Mode | `cvss_plus_mt_vector` (JSON/SARIF) | `mt_overlay` (Display / Token) | Use Case |
| :--- | :--- | :--- | :--- |
| **`hybrid`** *(default)* | `null` | `CBS:8.8/MT:4` | Strict FIRST.org CVSS parsers stay safe while CLI/tickets get a clean, version-honest token. |
| **`prefix`** | `CBS:8.8/MT:4` | `CBS:8.8/MT:4` | Single non-null token pipelines without `CVSS:` version guessing. |
| **`compat`** | `CVSS:<ver>/CBS:8.8/MT:4` | `CVSS:<ver>/CBS:8.8/MT:4` | Opt-in fallback for legacy pipelines whose regexes strictly require `^CVSS:` (`<ver>` configurable via `--cvss-version 3.0\|3.1\|4.0`). |

For `delta-t manual --json` (where no CVSS input exists), `cvss_plus_mt_vector` is `null` and `mt_overlay` carries the full `CARVER-V:1.0/C:.../MT:<1-5>` vector.

---

## 3. Exact CVSS v3.0 / v3.1 / v4.0 Handling

1. **CVSS v3.0 & v3.1:** Computed using FIRST.org's exact Base, Temporal, and Environmental equations with version-accurate rounding (`ceil` in v3.0; integer `Roundup` in v3.1) and version-specific Environmental `ModifiedImpact` (`^15` in v3.0 vs. `0.9731`/`^13` in v3.1). Temporal (`E`, `RL`, `RC`) and Environmental (`M*`, `CR`/`IR`/`AR`) metrics are parsed and reflected in `effective_score` and `exploit_maturity`.
2. **CVSS v4.0:** Computed using the **exact FIRST.org MacroVector (`EQ1`–`EQ6`) 270-entry lookup table and exact rational / `Decimal` max-severity distance interpolation** (`ROUND_HALF_UP` to 1 decimal place, zero IEEE-754 float-tie errors). Threat (`E`) and Supplemental (`AU`, `R`, `S`, `RE`, `V`, `U` Title Case) metrics feed directly into CARVER-V and SSVC without discarding data.
3. **Strict Validation & Round-Trip:** Malformed vectors, misplaced/duplicate `CVSS:` prefixes, empty `//` segments, duplicate `/MT:` tokens, missing mandatory base metrics, duplicate keys, or out-of-range scores MUST raise a hard validation error rather than silently returning `0.0`. `CVSS:<3.0|3.1|4.0>/CBS:<score>(/MT:<1-5>)` compat tokens round-trip cleanly with `metrics_known = false`.
4. **No Synthetic CIA Fabrication:** Numeric-only `CBS` inputs MUST set `metrics_known = false` and MUST NOT synthesize `C:H/I:H/A:H` (which would otherwise corrupt Recuperability for Availability-only weaknesses like `CWE-400`).

---

## 4. Unified Ordinal Tempo & Constant-Hazard EPSS OODA Model

All operational tempo math operates in **minutes** mapped onto hand-authored ordinal anchors.

> **Model Provenance & Non-Stopwatch Disclosure:** `MT_TAU_D_MINUTES` and `_ADVERSARY_LADDER` are **hand-authored ordinal operational anchors**, NOT empirically fitted distributions of real-world exploitation or remediation times. Across all discrete `(A, V, Rz)` inputs and KEV/Ransomware/PoC overrides, the model produces exactly **`18` distinct `τ_A` values** (`14` without threat-intel overrides) and **`86` distinct `Δt` values** (`67` without overrides). `Δt` is an auditable ordinal tempo comparison rendered in human-readable time units — CLI and JSON outputs expose `adversary_tempo_index` (`T_A = mean(A, V, Rz)`) alongside `MT` so operators see the underlying ordinal inputs directly.

### 4.1 Defender Time Constant ($\tau_D$), 5-Tier Evidence Hierarchy & Explicit Org Calibration
Mitigation Tempo (`MT`, `1`–`5`) maps deterministically to the estimated time to deploy an **$\eta = 0.80$ (80%) assumed containment guardrail** (default ordinal anchor ladder, customizable per organization via explicit `--config <path>` `.delta-t.toml` `[tempo]` or `--tau-d-minutes`, subject to the hard floor `1.0 <= tau_d_minutes <= 525600.0`):

> **Configuration Security Rule (No Untrusted Auto-Discovery & Descriptor-Safe Loading):** Implementations MUST **NEVER** auto-load `.delta-t.toml` from a scanned target repository. Configuration overrides apply **only** when explicitly passed via `--config <path>` (or `config_path` in the Python API) and MUST be loaded via descriptor-based `os.open(..., O_RDONLY | O_NOFOLLOW)` + `os.fstat(fd)` regular-file and bounded-size (`<= 64 KiB`) verification (`load_delta_t_config()`) to eliminate symlink/TOCTOU/FIFO attacks. Explicit CLI / API / GitHub Action arguments ALWAYS override values from `--config`, and any active overrides MUST be surfaced transparently in `config_applied` (`{"source_path": ..., "overrides": {...}}`). In CI, the reusable GitHub Action (`action.yml`) isolates execution in `scripts/run_action.py` invoked via `python3 -S` (stripping `""`/`.` from `sys.path` before stdlib/package imports to prevent CWD module shadowing from untrusted PR checkouts) and refuses `config` paths resolving inside the scanned target repository unless `trust-repo-config: "true"` is explicitly set.

| `MT` | Tier | Default $\tau_D$ (minutes) | Operational Meaning |
| :---: | :--- | :---: | :--- |
| **`5`** | Autonomous | `15` | Zero-human-gate WAF rule, feature-flag kill switch, gateway auth clamp, or automated secret rotation |
| **`4`** | Rapid | `240` (4h) | Verified CI/CD test + canary hotfix rollout |
| **`3`** | Standard | `2,880` (48h) | Normal human review & 24–72h engineering release |
| **`2`** | Heavy | `14,400` (10d) | Multi-service dependency bump or coordinated schema migration |
| **`1`** | Architectural | `43,200` (30d+) | Protocol, firmware, or hardware redesign |

Because static code inspection cannot prove production containment effectiveness, every assessment reports both an explicit canonical 5-tier **`mt_evidence_level`** (`standalone_mitigation_tempo.evidence_level`, paired with optional `standalone_mitigation_tempo.evidence_ref` via `--mt-evidence-ref` and echoed in `inputs.extra_factors.mt_evidence_level`) **and** an explicit **`evidence_provenance`** field (`standalone_mitigation_tempo.evidence_provenance`: `"static_analysis"` | `"operator_asserted"`):
1. `static` (`evidence_provenance = "static_analysis"`) — Static repository / AST / workflow inspection or default ordinal anchors. Pure static inspection (even with CI workflows, generic unit tests, and matched guardrail primitives) MUST cap at `static`.
2. `configured` (`evidence_provenance = "operator_asserted"`) — Operator explicitly confirmed a guardrail on the affected path (`--waf`) or supplied an unreferenced timing override (`--tau-d-minutes` / `tau_d_ladder` without `--mt-evidence-ref`).
3. `tested` (`evidence_provenance = "operator_asserted"`) — Operator declared that containment guardrail deployment/failover has been actively tested (`--mt-evidence-level tested`).
4. `operational-measured` (`evidence_provenance = "operator_asserted"`) — Operator supplied empirically measured org deployment latency (`--tau-d-minutes >= 1.0` or explicit `--config` `[tempo].tau_d_ladder` / `tau_d_minutes`) backed by an evidence reference (`--mt-evidence-ref` / `mt_evidence_ref`).
5. `effectiveness-verified` (`evidence_provenance = "operator_asserted"`) — Operator supplied measured deployment latency, an explicit containment efficacy parameter (`--eta` or `[tempo].eta`, NOT the default `0.80` fallback), **and** a non-empty evidence reference (`--mt-evidence-ref` / `mt_evidence_ref`). Implementations MUST fail closed (`ValueError`) if `effectiveness-verified` is requested without both explicit `eta` and `mt_evidence_ref`.

> **Operator-Asserted Evidence Disclosure:** All four elevated `mt_evidence_level` tiers (`configured`, `tested`, `operational-measured`, `effectiveness-verified`) carry `evidence_provenance = "operator_asserted"`. `delta-t` structurally validates required fields (`--tau-d-minutes`, `--eta`, `--mt-evidence-ref`) and surfaces them transparently in text/Markdown/JSON outputs, but **does not independently verify** external deployment telemetry or production guardrail efficacy unless backed by external verification tooling.

### 4.2 Adversary Time Constant ($\tau_A$)
Adversary tempo $T_A = (A + V + R_z) / 3 \in [1.0, 5.0]$ (bounded when physical/air-gapped $A = 1$ caps $T_A \le 2.0$, or $\le 3.0$ under confirmed active exploitation; local $A = 2$ caps $T_A \le 2.8$, or $\le 3.5$ if active) is interpolated log-linearly across the matching minute ladder:
- $T_A = 1.0 \to 43{,}200\text{m}$ (`30d`)
- $T_A = 2.0 \to 14{,}400\text{m}$ (`10d`)
- $T_A = 3.0 \to 2{,}880\text{m}$ (`48h`)
- $T_A = 4.0 \to 240\text{m}$ (`4h`)
- $T_A = 5.0 \to 60\text{m}$ (`1h`)

If `contact_observed` is asserted (an exploit attempt observed in local/perimeter telemetry — even if blocked or unsuccessful — or `--clock-origin contact-observed`), $\tau_A$ collapses immediately regardless of CISA KEV status: $\tau_A \le 15\text{m}$ when $A \ge 4$, $\tau_A \le 30\text{m}$ when $A = 3$, and $\tau_A \le 60\text{m}$ when $A \le 2$ (using existing pinned ladder/cap constants so the discrete cardinality remains `18` `τ_A` / `86` `Δt` states). Otherwise, if `kev_ransomware` is confirmed with $A \ge 4$, $\tau_A \le 15\text{m}$ ($\le 30\text{m}$ when $A = 3$). If `in_kev` or `CVSS E:A` with $A \ge 4$, $\tau_A \le 30\text{m}$. If `has_poc` or `CVSS E:P` with $A \ge 4$, $\tau_A \le 120\text{m}$. Every assessment records `delta_t.contact_observed` (`boolean`) and `delta_t.clock_origin` (`unknown | defect-introduction | private-discovery | public-disclosure | contact-observed`; see [`DOCTRINE.md`](DOCTRINE.md) §3–§4). Conflicting inputs (`clock_origin="contact-observed"` with `contact_observed=False`) MUST fail closed (`ValueError` / HTTP 400).

Deterministic **telemetry-completeness sensitivity bounds** (`tempo_band_min_minutes`, `tempo_band_max_minutes`, `tempo_band_human`) scale $\tau_A$ and $\tau_D$ by `telemetry_confidence` (`high`: $\pm 25\%$, `medium`: $\pm 40\%$, `low`: $\pm 60\%$). These are **deterministic sensitivity spreads**, NOT statistically calibrated 10th/90th percentiles. *(Deprecated `0.3.x` compatibility aliases `delta_t_p10_minutes`, `delta_t_p90_minutes`, and `delta_t_ci_human` were removed in `v0.4.0`.)*

### 4.3 Clock Margin ($\Delta t$) & Dimensionless Dominance Ratio ($\rho$)
$$\Delta t = \tau_A - \tau_D \qquad \rho = \frac{\tau_A}{\tau_D}$$
- **$\rho \ge 1.5$ (`INSIDE`)**: Defender operates inside the adversary's OODA loop.
- **$0.67 \le \rho < 1.5$ (`CONTESTED`)**: Tempo parity; deploy 80% guardrail immediately.
- **$\rho < 0.67$ (`BEHIND`)**: Adversary operates inside the defender's loop; automate guardrails or isolate immediately.

### 4.4 Constant-Hazard EPSS Exploitation-Activity Prior ($\lambda_A$) & Guardrail Hazard-Reduction Factor ($\eta$)
When FIRST.org `EPSS` ($p \in [0, 1]$, finite) over a 30-day horizon ($30\text{ d} = 43{,}200\text{ min}$) is available:
$$\lambda_{\text{min}} = -\frac{\ln(1 - p)}{43{,}200\text{ min}} \qquad \lambda_{\text{day}} = 1{,}440 \cdot \lambda_{\text{min}} = -\frac{\ln(1 - p)}{30\text{ d}}$$
JSON payloads report `survival.lambda_per_day` ($\text{day}^{-1}$). At the analytic boundary $p = 1.0$, $\lambda_A \to \infty$ (`lambda_per_day = null`), $P_{14\text{d}} = P_{\text{pre}} = P_{\text{guarded}} = 1.0$, and `modeled_14d_exposure_reduction = 0.0`.

**Exact Definition of $\eta$ (`--eta`, default `0.80`):** $\eta \in [0.0, 1.0]$ is the **fractional post-guardrail hazard reduction factor** applied to the constant-hazard rate $\lambda_{\text{min}}$ after guardrail deployment ($t > \tau_D$). For $t \le \tau_D$, the modeled hazard rate is $\lambda_{\text{min}}$; for $t > \tau_D$, the residual modeled hazard rate is $(1 - \eta)\lambda_{\text{min}}$ ($\eta = 0.0$ denotes zero hazard reduction; $\eta = 1.0$ denotes complete elimination of modeled post-guardrail exposure). The default $\eta = 0.80$ is a transparent modeling baseline assumption (NOT an empirically verified guarantee) unless the operator supplies an explicit measured `--eta` + `--mt-evidence-ref` under `mt_evidence_level = "effectiveness-verified"`.

Over a 14-day CISA BOD 22-01 baseline window ($\tau_{\text{full}} = 20{,}160$ minutes):
- Unmitigated 14-day exploitation-activity prior: $P_{14\text{d}} = 1 - e^{-\lambda_{\text{min}} \tau_{\text{full}}}$ (`p_exploitation_activity_14d_unmitigated`).
- Pre-guardrail exposure prior (clamped to the 14-day window): $P_{\text{pre}} = 1 - e^{-\lambda_{\text{min}} \min(\tau_D, \tau_{\text{full}})}$ (`p_exploitation_activity_pre_guardrail`).
- Deploying a containment guardrail with hazard-reduction factor $\eta$ at $\tau_D$ yields piecewise-constant hazard exposure (`p_exploitation_activity_14d_guarded`):
$$P_{\text{guarded}} = 1 - \exp\!\Big(-\lambda_{\text{min}} \big[\min(\tau_D, \tau_{\text{full}}) + (1 - \eta)\max(0, \tau_{\text{full}} - \tau_D)\big]\Big)$$
- Modeled 14-day exposure reduction: `modeled_14d_exposure_reduction` $= (P_{14\text{d}} - P_{\text{guarded}}) / P_{14\text{d}}$. *(Deprecated `0.3.x` `p_breach_*` / `relative_14d_risk_reduction` aliases were removed in `v0.4.0`.)*

> **Semantic Caveat (Population Prior vs. Asset Breach Probability):** Per FIRST.org, EPSS estimates the population-level probability of *observed exploitation activity* in the wild within 30 days — NOT the probability that a specific asset will be *successfully breached*. Constant-hazard exponential conversion is a transparent mathematical prior; for air-gapped (`A = 1`) or segmented enclaves it is strictly a conservative upper bound.

---

## 5. CARVER-V 6-Axis Target Matrix & Anti-Gaming Invariants

Every axis is scored `1–5` (raw sum $\Sigma \in [6, 30]$, normalized index $10 \cdot (\Sigma - 6)/24 \in [0.0, 10.0]$) and MUST emit a structured `audit_trail` of `{rule_id, signal, effect, source}` records.

> **Axis Correlation / CWE-Prior Dominance Disclosure:** Four of the six CARVER-V axes (`R`, `V`, `E`, `Rz`) initialize from a single hand-authored lookup entry in the 207-CWE catalog (`src/delta_t/cwe.py`) before CVSS, threat-intel, and target-context adjustments apply. Consequently, `C`, `A`, and `MT` carry most of the target-specific variance when threat intelligence is absent. The CWE prior table is snapshot-pinned in tests so edits are always explicitly reviewed.

### Mandatory Anti-Gaming Invariants
1. **Private Federal HVA Dominance:** A 0-star private `hvasset` repository MUST always score `C = 5` and `E >= 4` (`E = 5` for non-availability or `secrets-pii`), and MUST NEVER score below a 500-star public `sandbox` repository on `C` or `E`.
2. **Archetype Separation (`service` vs. `library` vs. `infra` vs. `cli`):** Raw GitHub stars MUST NEVER force `E = 5` or `C = 5`. Reaching `E = 5` via library supply-chain fan-out requires verified package registry 30-day downloads (PyPI/npm/crates.io $\ge 1\text{M}$); unverified fork/clone counts alone are capped at `E <= 4`. Deployed services weight mission tier, data sensitivity, and high-impact cross-boundary scope.
3. **Unknown Visibility Conservatism:** A local/air-gapped repository without a verified public remote MUST report `visibility = "unknown"` (never silently `"public"`), preventing false `Rz` / `C` inflation.
4. **Exposure Cannot Violate Attack Vector or PR/UI Barriers:** `--exposure internet` MUST NEVER promote CVSS `AV:L` (`A <= 2`), `AV:P` (`A = 1`), or `AV:A` (`A <= 3`), and when CVSS metrics are known MUST NOT raise `A` above CVSS-derived `A` (preserving `PR:H` and `UI:R`/`UI:P`/`UI:A` barriers; `PR:L` applies a compound `-1` only with active/required `UI:R`/`UI:A`, not passive `UI:P`).
5. **Verified `MT` Primitives & CWE Feasibility:**
   - Empty `.github/workflows/` directories, `#`-commented commands, `echo` strings, or lint-only workflows MUST NOT award `+1` CI credit; workflows MUST invoke a verified test runner or reusable test workflow on executable `run:`/`script:`/`uses:` lines.
   - Test detection MUST verify real non-empty test definitions (e.g., Python AST substantive `def test_*` bodies rejecting `pass`/`...`/docstring-only stubs; comment- and string-stripped JS/TS/Go/Rust/JVM non-empty test bodies), never substring matching `"test"` in filenames like `latest.json` or `attestation.txt`.
   - Guardrail credit (`+1`) requires a verified, comment-/string-stripped, live-branch config/code primitive (`edge-waf`, `rate-limit`, `gateway-auth`, `feature-flag`, `iam-egress`, `secret-rotation`, `app-middleware`) that is **compatible with the vulnerability's CWE guardrail classes**. CWEs containing `code-rebuild-only` without a verified compatible guardrail cap `MT <= 3`; memory-safety CWEs always cap `MT <= 3` unless the operator explicitly confirms a runtime toggle on the affected path (`--waf`).
6. **Code-Confirmed & Symlink-Safe Crown Jewels:** Crown-jewel matching strips comments/strings, ignores `.github/workflows/`, tests, docs, examples, and benign everyday filenames (`secret_santa`, `login_copy`, `session_timer`, `cluster_kmeans`, `vault_animation`, `invoice_template`), enforces symlink-escape confinement within `repo_root`/`scan_root`, and supports `--path <subdir>` isolation for monorepos.
7. **Low-EPSS Dampening:** `EPSS < 0.01` without active KEV/PoC/Exploit Maturity dampens `V` by `-1`.
8. **Zero- & Low-Impact CVSS Fidelity:** When explicit CVSS metrics confirm zero technical impact (`base_score == 0.0` with no safety impact, e.g., informational / Bugcrowd `P5` vectors), `R`, `V` (unless active KEV/PoC), and `E` clamp to `1` rather than inheriting high CWE floors. When explicit CVSS metrics have strictly Low/None CIA impact (`C/I/A != H`, no high subsequent impact, no safety impact, and not actively exploited in CISA KEV / `E:A`), CWE-derived baseline `R` and `E` are bounded (`R <= 2` when `C:N`, `R <= 3` when `C:L`, baseline `E <= 3` prior to mission/registry/scope elevation).
9. **Manifest & AST Dependency Reachability Pruning:** On local checkouts, if an affected dependency is confined exclusively to `devDependencies` / optional dev-test groups or test-only imports, `A` and `E` cap at `<= 2` (`A-DEV-DEP-ONLY`, `E-DEV-DEP-ONLY`). If declared in runtime dependencies for a scanned language ecosystem (`pypi`, `npm`, `cargo`, `go`) with zero live runtime imports, `A` is dampened by `-1` and capped at `<= 3` (`A-PKG-UNIMPORTED`).
10. **SSVC-Primary Precedence, Pre-Exploit Tempo Readiness Advisory & Static Tempo Gate Safety Floor:** SSVC is the **single primary remediation action** (`priority_tier`, `operational_dispatch`, `recommended_sla`). When `SSVC` is `TRACK`/`TRACK*` on a reachable non-sandbox asset ($A \ge 4, C \ge 3$) whose defender tempo is severely overrun ($\rho \le 0.25\times$, `BEHIND`), `pre_exploit_tempo_deficit = true` emits a separate secondary `readiness_advisory` without contradicting the primary SSVC patch timeline. Opt-in `--fail-on-tempo BEHIND|CONTESTED` gates enforce OODA tempo policies independently and apply a default **`MT:3` (`2,880m` / `48h`) safety floor** whenever `mt_evidence_level == "static"` so unverified static repo files cannot silently bypass CI tempo gates (unless explicitly opted in via `--allow-static-tempo-gate` or operator-confirmed via `--waf` / `--tau-d-minutes` / `--config`; see §6.4).

---

## 6. SSVC Decision Trees (CISA Coordinator v2.0.3 & CERT/CC Deployer v1.0.0) & 2D Dispatch

Instead of linear sum cutoffs, `delta-t` evaluates authentic SSVC decision tables vendored directly from the MIT (SEI)-licensed `CERTCC/SSVC` `data/json/decision_tables/` corpus at pinned commit `d65fa668eb51c63a090b2b2c4dfa975338b2475a` (see [`NOTICE`](NOTICE) and `tests/fixtures/ssvc/`). Every cell of all three tables is verified against the vendored JSON in CI (`tests/test_v034_ssvc_and_sync.py`).

### 6.1 Role-Neutral Output Fields & Per-Factor `input_provenance` (`carver-v/1.1-draft`)
Every assessment JSON payload MUST separate role-neutral SSVC decisions from CISA-Coordinator-specific fields:
- `carver_v.ssvc_decision` *(always populated)*: Role-neutral SSVC decision (`ACT | ATTEND | TRACK* | TRACK` for `coordinator`; `IMMEDIATE | OUT-OF-CYCLE | SCHEDULED | DEFER` for `deployer`).
- `carver_v.gov_cisa_ssvc_decision`: Strictly populated with `ACT | ATTEND | TRACK* | TRACK` when `ssvc_role == "coordinator"`, and strictly **`null`** when `ssvc_role == "deployer"` (CERT/CC Deployer verbs MUST NEVER be emitted under `gov_cisa_ssvc_decision`).
- `carver_v.ssvc_decision_tree.input_provenance`: Per-factor provenance object recording how each SSVC decision point was derived:
  - Coordinator keys: `exploitation_source` (`operator_contact_observed | cisa_kev | cvss_exploit_maturity | confirmed_poc | epss_inferred | default_none`), `automatable_source` (`cvss4_au | carver_inferred`), `technical_impact_source` (`cvss_cia_inferred | carver_inferred`), `mission_wellbeing_source` (`mission_tier_inferred | cvss4_safety_inferred | carver_c_inferred`).
  - Deployer keys: `exploitation_source`, `exposure_source` (`operator_explicit | system_exposure_flag | cvss_av_inferred | default_open`), `automatable_source`, `safety_impact_source` (`operator_explicit | cvss4_safety_assumed_critical | default_negligible_unverified`), `mission_impact_source` (`operator_explicit | mission_tier_inferred | carver_c_inferred`), and `human_impact_source` (`certcc_human_impact_1_0_0`).
  - Whenever FIRST EPSS thresholds (`>= 0.70` → `active`, `>= 0.15` → `poc`) drive `exploitation`, `exploitation_source = "epss_inferred"` MUST be emitted alongside an explicit audit entry clarifying that EPSS is a population exploitation-activity prior rather than confirmed active exploitation or PoC.

### 6.2 CISA Coordinator / Federal Tree (`--ssvc-role coordinator`, default — 36 rows)
Source: `cisa_coordinator_2_0_3.json` (`ACT` | `ATTEND` | `TRACK*` | `TRACK`) across 4 decision points:
- **Exploitation (`active` | `poc` | `none`):** `active` = operator-observed exploit attempt (`--contact-observed`, `operator_contact_observed`, even if blocked/unsuccessful), CISA KEV (`cisa_kev`), `CVSS E:A` (`cvss_exploit_maturity`), or `EPSS >= 0.70` (`epss_inferred`); `poc` = confirmed PoC (`confirmed_poc`), `CVSS E:P` (`cvss_exploit_maturity`), or `EPSS >= 0.15` (`epss_inferred`); else `none` (`default_none`).
- **Automatable (`yes` | `no`):** Explicit `CVSS 4.0 AU:Y/N` (`cvss4_au`), else `yes` iff `A >= 4`, `V >= 4`, `Rz >= 4` (`carver_inferred`).
- **Technical Impact (`total` | `partial`):** `total` = (`C:H` & `I:H`), high-impact scope/subsequent change (`CVSS 3.x S:C` with `C:H` or `I:H`, or `CVSS 4.0 SC:H`, `SI:H`, `MSI:S`, or `MSA:S`), `R >= 5`, or (`E >= 5` & `R >= 4`). Minor client-side `S:C/C:L/I:L/A:N` XSS/Open Redirect and pure-availability subsequent impact (`S:C/C:N/I:N/A:H` or `SC:N/SI:N/SA:H` without `MSI:S`/`MSA:S` safety impact) stay `partial`.
- **Mission & Well-Being (`high` | `medium` | `low`):** `low` for `sandbox` (unless physical safety impact); `high` for `hvasset`, `safety_impact`, or `C >= 5`; else `medium` (`C >= 3`) or `low`.

`ACT` is strictly gated on `active` exploitation with `high` (or `medium` + `automatable` + `total`) mission impact; `sandbox` assets can never reach `ACT` unless physical safety impact (`CVSS 4.0 S:P` / `MSI:S` / `MSA:S`) triggers the safety override.

### 6.3 CERT/CC Deployer Patch Application Priority (`--ssvc-role deployer` — 72 rows + 16-row Human Impact)
Sources: `deployer_patch_application_priority_1_0_0.json` (`IMMEDIATE` | `OUT-OF-CYCLE` | `SCHEDULED` | `DEFER`) + `human_impact_1_0_0.json` (`ssvc:HI:2.0.2`).

| CERT/CC Decision Point | `delta-t` Flag / Source | Deterministic Mapping & Provenance |
| :--- | :--- | :--- |
| **Exploitation** (`ssvc:E:1.1.0`: `none`, `poc`, `active`) | KEV / `CVSS E` / PoC / EPSS | Same deterministic rule as Coordinator §6.2; records `exploitation_source` (`epss_inferred` when EPSS threshold triggered). |
| **System Exposure** (`ssvc:EXP:1.0.1`: `small`, `controlled`, `open`) | `--ssvc-exposure` (`auto\|small\|controlled\|open`), else `--exposure`, else CVSS `AV` | Explicit `--ssvc-exposure` wins (`operator_explicit`). Else explicit `--exposure != auto` maps cleanly (`airgapped` → `small`, `internal` → `controlled`, `internet` & `auth-internet` → conservative `open`, `system_exposure_flag`) — **CVSS `AV:L`/`AV:A` MUST NOT silently downgrade an explicitly internet-exposed host**. Only when `--exposure auto` is used does CVSS `AV` infer exposure (`P` → `small`, `L`/`A` → `controlled`, `N` → `open`, `cvss_av_inferred`; else `default_open`). |
| **Automatable** (`ssvc:A:2.0.0`: `no`, `yes`) | `CVSS 4.0 AU` or `(A, V, Rz)` | Explicit `AU:Y/N` (`cvss4_au`), else `yes` iff `A >= 4`, `V >= 4`, `Rz >= 4` (`carver_inferred`). |
| **Safety Impact** (`ssvc:SI:2.0.1`: `negligible`, `marginal`, `critical`, `catastrophic`) | `--safety-impact` (`auto\|none\|negligible\|minor\|marginal\|major\|critical\|catastrophic`) or CVSS v4.0 `S:P`/`MSI:S`/`MSA:S` | Explicit flag wins (`operator_explicit`). Otherwise CVSS v4.0 safety flag maps to `critical` as an explicit project assumption (`cvss4_safety_assumed_critical`, not a CERT/CC rule); absence defaults to `negligible` (`default_negligible_unverified`). |
| **Mission Impact** (`ssvc:MI:2.0.0`: `degraded`, `mef_support_crippled`, `mef_failure`, `mission_failure`) | `--mission-impact` (`auto\|degraded\|mef_support_crippled\|mef_failure\|mission_failure`), else `--mission-tier`, else `C` | Explicit `--mission-impact` wins (`operator_explicit`), enabling direct `mission_failure` → `human_impact = "very high"` even when `safety_impact = "negligible"`. Else explicit `--mission-tier` maps (`hvasset` → `mef_failure`, `prod` → `mef_support_crippled`, `internal`/`sandbox` → `degraded`, `mission_tier_inferred`). Else (`--mission-tier auto`) derives from `C` (`C >= 5` → `mef_failure`, `C >= 3` → `mef_support_crippled`, else `degraded`, `carver_c_inferred`). |
| **Human Impact** (`ssvc:HI:2.0.2`: `low`, `medium`, `high`, `very high`) | Composite `CERTCC_HUMAN_IMPACT_TABLE[(SI, MI)]` | Evaluated fail-closed via the 16-row CERT/CC `human_impact_1_0_0.json` table (`human_impact_source = "certcc_human_impact_1_0_0"`). Missing composite keys MUST raise an explicit error (never silently fall back to `"low"`). |

**Strict Safety/Mission Mode (`--strict-ssvc`):** When `--strict-ssvc` is enabled with `--ssvc-role deployer`, implementations MUST fail closed (`ValueError` / exit `1`) if `safety_impact == "auto"` (without a CVSS v4.0 safety indicator) or `mission_impact == "auto"`, forcing explicit operator inputs in safety-sensitive or high-assurance environments.

> **Standards Authenticity (`v0.4.0+`):** Only the two authentic, vendored CERT/CC SSVC trees (`coordinator` and `deployer`) are supported. The deprecated `0.3.x` `deployer-legacy` escape hatch was removed in `v0.4.0`.

### 6.4 Cross-Role `--fail-on` Gate Compatibility & 2D Dispatch
Both Coordinator and Deployer verbs are accepted by `--fail-on` using the exact 4-rank equivalence table below:

| Rank | CERT/CC Deployer v1.0.0 | CISA Coordinator v2.0.3 | `--fail-on` Gate Behavior |
| :---: | :--- | :--- | :--- |
| `4` | `IMMEDIATE` | `ACT` | `--fail-on ACT` or `--fail-on IMMEDIATE` triggers at rank ≥ 4 |
| `3` | `OUT-OF-CYCLE` | `ATTEND` | `--fail-on ATTEND` or `--fail-on OUT-OF-CYCLE` triggers at rank ≥ 3 |
| `2` | `SCHEDULED` | `TRACK*` | `--fail-on TRACK*` or `--fail-on SCHEDULED` triggers at rank ≥ 2 |
| `1` | `DEFER` | `TRACK` | `--fail-on TRACK` or `--fail-on DEFER` triggers at rank ≥ 1 |

Operational SLAs strictly respect $\tau_D$ ceilings (`MT:5 < 15m`, `MT:4 < 4h`, `MT:3 < 24-72h`, `ATTEND`/`OUT-OF-CYCLE` + `MT:1` uses interim isolation `< 72h` + architectural redesign `> 30d`), and SSVC is paired with `MT` in a 2D `operational_dispatch` directive.

**`--fail-on-tempo` Static-Evidence Safety Floor (`MT:3` / `48h`) & `--allow-static-tempo-gate`:**
When `--fail-on-tempo BEHIND|CONTESTED` is evaluated across `delta-t assess`, `delta-t batch`, or `action.yml` (`scripts/run_action.py`), if `standalone_mitigation_tempo.evidence_level == "static"` (`evidence_provenance == "static_analysis"`), implementations MUST clamp the effective defender latency used by the gate to at least **`MT:3` (`2,880` minutes / `48h`)** (`gate_tau_d = max(tau_d_minutes, 2880.0)`) and recompute $\rho = \tau_A / \text{gate\_tau\_d}$ before comparing against the gate threshold. This prevents an untrusted PR from dropping trivial static files (CI workflow YAML + minimal unit test + undeployed WAF config) to raise static `MT` to `4`–`5` (`240m`/`15m`) and bypass a CI tempo gate. Normal displayed `MT` and `ooda.status` remain unchanged; teams satisfy `--fail-on-tempo` legitimately via operator-confirmed evidence (`--waf`, `--tau-d-minutes`, or explicit `--config`), or may explicitly opt into trusting static-only `MT:4`–`5` in CI gates via `--allow-static-tempo-gate` (GitHub Action input `allow-static-tempo-gate: "true"`).

---

## 7. `0.3.0` Operational Extensions (VRT, Batch Ingestion, & Fusion Center)

1. **Bugcrowd VRT Priors (`--vrt`):** Callers without a CVE/GHSA or CVSS vector MAY supply a Bugcrowd VRT priority (`P1`–`P5`), canonical VRT ID, or alias (`sqli`, `idor`, `ssrf`, etc.) to resolve deterministic CWE, CVSS v3.1/v4.0, baseline EPSS, and PoC defaults without inventing arbitrary severities.
2. **Multi-Scanner Batch Triage (`delta-t batch --from <report>`):** Implementations auto-detect Trivy, Grype, OSV-Scanner, GitHub Dependabot, `pip-audit`, SARIF v2.1.0, and JSONL/CVE lists, scan the target repository once, batch-enrich FIRST.org EPSS (100 CVEs/request) and CISA KEV (or optional `--intel-mirror` / `--kev-file`), prune unreachable `devDependencies`, and rank findings by SSVC, OODA tempo status, and $\Delta t$.
3. **Local-First Δt Fusion Center (`delta-t ingest`, `delta-t fuse`, `delta-t ledger`):**
   - Persists immutable `v1` assessments in a local SQLite WAL ledger scoped by a 4-tier asset hierarchy (`company → app → repo → surface`) and optionally writes versioned JSON reports (`.v1.json`, `.v2.json`) carrying an optional top-level `fusion` metadata object (see [`schemas/carver-v-1.0.schema.json`](schemas/carver-v-1.0.schema.json)).
   - **Fail-Closed 3-Step Chain Sandwich:** (1) deterministic `$0` CWE/CVSS catalyst prefilter (8 directed transitions + anti-gaming `Low`/read-only guards), (2) **mandatory** BYO-API LLM handoff verification (`Confidence >= 0.75`, configured via `.env`, CLI `--llm-url`/`--llm-style`/`--llm-effort`, or interactive TTY prompt), and (3) deterministic CVSS v4.0 + `CARVER-V` compound re-scoring. Unverified candidates MUST NOT rewrite reports or emit escalation alerts (`exit 3` on `--fail-on-escalation`).
