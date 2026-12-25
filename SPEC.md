# Δt / CARVER-V/MT Specification (`v1.0-draft`, pre-release `0.2.0`)

**Status:** Pre-Beta Draft Specification (`carver-v/1.0-draft`)
**Author:** ThatRetiredDude
**License:** Apache-2.0 (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE))
**Reference Implementation:** `delta-t` (`0.2.0`, zero-dependency Python stdlib)
**JSON Schema:** [`schemas/carver-v-1.0.schema.json`](schemas/carver-v-1.0.schema.json)

---

## 1. Purpose & Scope

Static vulnerability severity frameworks (`CVSS` + `CWE`) score flaws in a laboratory vacuum. They omit target mission criticality, irreversibility of compromise, downstream supply-chain fan-out, and—most critically—whether the defender can ship an **80% containment guardrail** faster than an automated adversary can discover and exploit the flaw.

**`Δt` (`delta-t`)** formalizes two interoperable layers:

1. **Standalone Mitigation Tempo (`MT`) Overlay:** A drop-in `/MT:<1-5>` suffix compatible with existing `CVSS:3.0`, `CVSS:3.1`, and `CVSS:4.0` vectors (and numeric-only `CBS` scores) for compliance-bound organizations.
2. **Full `CARVER-V/MT` + `Δt` Operational Scoring Engine:** A deterministic 6-axis DHS/SOF **CARVER** target-acquisition matrix paired with a unified clock-time OODA model ($\tau_D, \tau_A, \Delta t, \rho, \lambda_A, \eta$) and a faithful 4-factor **CISA SSVC** Deployer Decision Tree.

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

---

## 3. Exact CVSS v3.0 / v3.1 / v4.0 Handling

1. **CVSS v3.0 & v3.1:** Computed using FIRST.org's exact Impact/Exploitability equations with version-accurate rounding (`ceil` in v3.0; integer `Roundup` in v3.1). Temporal (`E`, `RL`, `RC`) and modified Environmental (`M*`) metrics are parsed and reflected in `effective_score` and `exploit_maturity`.
2. **CVSS v4.0:** Computed using the **exact FIRST.org MacroVector (`EQ1`–`EQ6`) 270-entry lookup table and max-severity distance interpolation** (`ROUND_HALF_UP` to 1 decimal place). Threat (`E`) and Supplemental (`AU`, `R`, `S`, `RE`, `V`) metrics feed directly into CARVER-V and SSVC without discarding data.
3. **Strict Validation:** Malformed vectors, missing mandatory base metrics, duplicate keys, or out-of-range scores MUST raise a hard validation error rather than silently returning `0.0`.
4. **No Synthetic CIA Fabrication:** Numeric-only `CBS` inputs MUST set `metrics_known = false` and MUST NOT synthesize `C:H/I:H/A:H` (which would otherwise corrupt Recuperability for Availability-only weaknesses like `CWE-400`).

---

## 4. Unified Clock-Time & Survival-Analysis OODA Model

All operational tempo math operates in calibrated **minutes** (zero mixing of ordinal scales with logarithmic time buckets).

### 4.1 Defender Time Constant ($\tau_D$)
Mitigation Tempo (`MT`, `1`–`5`) maps deterministically to the estimated time to deploy an **$\eta = 0.80$ (80%) containment guardrail**:

| `MT` | Tier | $\tau_D$ (minutes) | Operational Meaning |
| :---: | :--- | :---: | :--- |
| **`5`** | Autonomous | `15` | Zero-human-gate WAF rule, feature-flag kill switch, gateway auth clamp, or automated secret rotation |
| **`4`** | Rapid | `240` (4h) | Verified CI/CD test + canary hotfix rollout |
| **`3`** | Standard | `2,880` (48h) | Normal human review & 24–72h engineering release |
| **`2`** | Heavy | `14,400` (10d) | Multi-service dependency bump or coordinated schema migration |
| **`1`** | Architectural | `43,200` (30d+) | Protocol, firmware, or hardware redesign |

### 4.2 Adversary Time Constant ($\tau_A$)
Adversary tempo $T_A = (A + V + R_z) / 3 \in [1.0, 5.0]$ (bounded when physical/air-gapped $A = 1$ caps $T_A \le 2.0$, or $\le 3.0$ under confirmed active exploitation; local $A = 2$ caps $T_A \le 2.8$, or $\le 3.5$ if active) is interpolated log-linearly across the matching minute ladder:
- $T_A = 1.0 \to 43{,}200\text{m}$ (`30d`)
- $T_A = 2.0 \to 14{,}400\text{m}$ (`10d`)
- $T_A = 3.0 \to 2{,}880\text{m}$ (`48h`)
- $T_A = 4.0 \to 240\text{m}$ (`4h`)
- $T_A = 5.0 \to 60\text{m}$ (`1h`)

If `in_kev` or `CVSS E:A` with $A \ge 4$, $\tau_A \le 30\text{m}$. If `has_poc` or `CVSS E:P` with $A \ge 4$, $\tau_A \le 120\text{m}$.

### 4.3 Clock Margin ($\Delta t$) & Dimensionless Dominance Ratio ($\rho$)
$$\Delta t = \tau_A - \tau_D \qquad \rho = \frac{\tau_A}{\tau_D}$$
- **$\rho \ge 1.5$ (`INSIDE`)**: Defender operates inside the adversary's OODA loop.
- **$0.67 \le \rho < 1.5$ (`CONTESTED`)**: Tempo parity; deploy 80% guardrail immediately.
- **$\rho < 0.67$ (`BEHIND`)**: Adversary operates inside the defender's loop; automate guardrails or isolate immediately.

### 4.4 Survival Hazard Rate ($\lambda_A$) & Guardrail Risk Reduction ($\eta$)
When FIRST.org `EPSS` ($p \in [0, 1]$ over 30 days = $43{,}200$ minutes) is available:
$$\lambda_A = -\frac{\ln(1 - p)}{43{,}200\text{ min}}$$
Over a 14-day CISA BOD 22-01 baseline window ($\tau_{\text{full}} = 20{,}160$ minutes), the unmitigated breach probability is $P_{14\text{d}} = 1 - e^{-\lambda_A \tau_{\text{full}}}$. Deploying an $\eta = 0.80$ containment guardrail at $\tau_D$ yields piecewise-constant hazard survival probability:
$$P_{\text{guarded}} = 1 - \exp\!\Big(-\lambda_A \big[\min(\tau_D, \tau_{\text{full}}) + (1 - \eta)\max(0, \tau_{\text{full}} - \tau_D)\big]\Big)$$

---

## 5. CARVER-V 6-Axis Target Matrix & Anti-Gaming Invariants

Every axis is scored `1–5` (raw sum $\Sigma \in [6, 30]$, normalized index $10 \cdot (\Sigma - 6)/24 \in [0.0, 10.0]$) and MUST emit a structured `audit_trail` of `{rule_id, signal, effect, source}` records.

### Mandatory Anti-Gaming Invariants
1. **Private Federal HVA Dominance:** A 0-star private `hvasset` repository MUST always score `C = 5` and `E >= 4` (`E = 5` for non-availability or `secrets-pii`), and MUST NEVER score below a 500-star public `sandbox` repository on `C` or `E`.
2. **Archetype Separation (`service` vs. `library` vs. `infra` vs. `cli`):** Raw GitHub stars MUST NEVER force `E = 5` or `C = 5`. Supply-chain fan-out (`E`) uses verified package registry 30-day downloads (PyPI/npm/crates.io), 14-day clones, and forks; deployed services weight mission tier, data sensitivity, and cross-boundary scope.
3. **Unknown Visibility Conservatism:** A local/air-gapped repository without a verified public remote MUST report `visibility = "unknown"` (never silently `"public"`), preventing false `Rz` / `C` inflation.
4. **Exposure Cannot Violate Attack Vector:** `--exposure internet` MUST NEVER promote CVSS `AV:L` (`A <= 2`) or `AV:P` (`A = 1`) into `A = 5`.
5. **Verified `MT` Primitives & CWE Feasibility:**
   - Empty `.github/workflows/` directories or lint-only workflows MUST NOT award `+1` CI credit; workflows MUST invoke a verified test runner.
   - Test detection MUST verify real test definitions (e.g., Python AST `def test_*`/`TestCase`, JS/Go/Rust/JVM test bodies), never substring matching `"test"` in filenames like `latest.json` or `attestation.txt`.
   - Guardrail credit (`+1`) requires a verified config/code primitive (`edge-waf`, `rate-limit`, `gateway-auth`, `feature-flag`, `iam-egress`, `secret-rotation`, `app-middleware`) that is **compatible with the vulnerability's CWE guardrail classes**. Non-edge rebuild-only flaws (`code-rebuild-only`) cap `MT <= 3`.
6. **Word-Boundary & Monorepo-Scoped Crown Jewels:** Crown-jewel matching uses path token boundaries and code/IaC symbol confirmation (never matching `AUTHORS.md`, `keyboard.py`, or `diameter.py`) and supports `--path <subdir>` isolation for monorepos.
7. **Low-EPSS Dampening:** `EPSS < 0.01` without active KEV/PoC/Exploit Maturity dampens `V` by `-1`.

---

## 6. CISA SSVC Deployer Decision Tree & 2D Dispatch

Instead of linear sum cutoffs, `delta-t` evaluates CISA's 4 orthogonal SSVC decision points:
- **Exploitation (`active` | `poc` | `none`):** `active` = KEV, `CVSS E:A`, or `EPSS >= 0.70`; `poc` = confirmed PoC, `CVSS E:P`, or `EPSS >= 0.15`; else `none`.
- **Automatable (`yes` | `no`):** Explicit `CVSS 4.0 AU:Y/N`, else `yes` iff `A >= 4`, `V >= 4`, `Rz >= 4`.
- **Technical Impact (`total` | `partial`):** `total` = (`C:H` & `I:H`), `scope_changed`, `R >= 5`, or (`E >= 5` & `R >= 4`).
- **Mission & Well-Being (`high` | `medium` | `low`):** `low` for `sandbox` (unless safety impact); `high` for `hvasset`, `safety_impact`, or `C >= 5`; else `medium` (`C >= 3`) or `low`.

`ACT` is strictly gated on `active` exploitation with `high` (or `medium` + `automatable` + `total`) mission impact; `sandbox` assets can never reach `ACT`. Operational SLAs strictly respect $\tau_D$ ceilings (`MT:5 < 15m`, `MT:4 < 4h`, `MT:3 < 24-72h`), and SSVC is paired with `MT` in a 2D `operational_dispatch` directive.
