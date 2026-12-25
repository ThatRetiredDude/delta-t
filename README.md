# CARVER-V + Mitigation Tempo (`CARVER-V/MT`)

> **Target-Centric Vulnerability Triage & Automated OODA Tempo Scoring for Autonomous Cyber Defense, Federal/DoD High-Value Assets, and Machine-Speed Bug Bounties.**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

---

## Why CVSS Alone Fails in an Automated Battlespace

Legacy vulnerability scoring (`CVSS` + `CWE`) was designed for human committee triage:
* **CVSS measures static laboratory severity, not target attractiveness.** A `9.8` on an isolated lunch-menu sandbox looks identical to a `9.8` on a production KMS or Federal High-Value Asset (HVA).
* **Zero awareness of Recuperability.** CVSS treats stateless availability hiccups and permanent cryptographic key/PII exfiltration as equivalent "High" letters—ignoring that you cannot *un-leak* exfiltrated secrets.
* **Zero awareness of Defender OODA Tempo.** As *MCDP 1 (Warfighting)* and Gen. Patton observe, *"A good plan violently executed now is better than a perfect plan executed next week."* Current scoring frameworks tell you how bad a bug looks on paper, **never how fast an 80% containment guardrail can be shipped to cut off the adversary's decision cycle.**

**`carver-v`** adapts the U.S. Special Operations / DHS **CARVER** target-acquisition matrix to software vulnerabilities—and pairs it with a modular **Mitigation Tempo (`MT`)** metric that can either **bolt directly onto existing CVSS v3.1 / v4.0 vectors** or drive a **full automated `CARVER-V/MT` assessment** straight from repository telemetry and live GitHub traffic.

---

## Two Ways to Adopt (Modular by Design)

### Mode 1: Drop-In `MT` Overlay on Existing CVSS / EPSS / CISA SSVC
Don't want to replace CVSS in your compliance pipeline? **Just append `MT:<1-5>` (Mitigation Tempo).**

```text
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MT:5
```

| `MT` Score | Tempo Tier | Time to 80% Containment Guardrail | Typical Mechanism |
| :---: | :--- | :--- | :--- |
| **`MT:5`** | **Autonomous** | **`< 15 min`** | Zero-human-gate WAF rule, feature-flag kill switch, IAM clamp, or auto-PR |
| **`MT:4`** | **Rapid** | **`< 4 hours`** | Automated CI/CD + test-verified hotfix & canary rollout |
| **`MT:3`** | **Standard** | **`24 – 72 hours`** | Normal human code review & scheduled release |
| **`MT:2`** | **Heavy** | **`1 – 2 weeks`** | Multi-service dependency bump or coordinated schema migration |
| **`MT:1`** | **Architectural** | **`> 30 days`** | Protocol, firmware, or hardware redesign |

> **Why `MT` alone changes triage immediately:** Between two `CVSS 8.8` bugs, the one with `MT:5` shouldn't sit in a 14-day ticket queue—an automated 80% guardrail closes the exposure in 15 minutes while engineers schedule the 100% refactor next sprint. Conversely, a high-severity bug with `MT:1` alerts leadership immediately that architectural compensating controls are mandatory.

---

### Mode 2: Full `CARVER-V + MT` Automated Target Matrix
Point `carver-v` at **any GitHub repository (`owner/repo` or URL) or local checkout**, feed it the **CWE** and **CVSS** (v3.0, v3.1, v4.0, or numeric score), and it automatically synthesizes repository traffic, clones/views, CI/test readiness, crown-jewel code paths, and federal/enterprise context into a deterministic vector:

```text
CARVER-V:1.0/C:5/A:5/R:5/V:5/E:4/Rz:5/MT:5   [29/30 -> ACT | 80% Guardrail < 60m]
```

| Axis | Name | Scored `1–5` From Repo Telemetry + CWE + CVSS + Context |
| :---: | :--- | :--- |
| **`C`** | **Criticality** | Crown-jewel code paths (`auth`, `kms`, `billing`, `iam`, `pii`), Federal HVA / FISMA mission tier, CISA KEV status, and ecosystem reach. |
| **`A`** | **Accessibility** | CVSS attack vector, privilege/UI barriers, and live network ingress (`internet`, `auth-internet`, `internal`, `airgapped`). |
| **`R`** | **Recuperability** | **Irreversibility of compromise** (`5` = permanent exfiltration / burned signing keys; `1` = stateless restart). |
| **`V`** | **Vulnerability** | **Weaponization velocity** — CWE exploitability prior, CVSS v4.0 `Automatable`, EPSS probability, and deterministic PoC availability. |
| **`E`** | **Effect** | **Blast radius & supply-chain cascade** — CVSS scope change amplified by live **GitHub 14-day clones/views, forks, watchers, and stars**. |
| **`Rz`** | **Recognizability** | **Machine-speed discoverability** — how fast an adversary's scanner or LLM agent spots the flaw (public AST + traffic visibility vs. private enclave). |
| **`MT`** | **Mitigation Tempo** | **Defender OODA speed** — automatically inferred from CI workflows, automated test suites, release recency, and edge WAF/feature-flag readiness. |

---

## Government, DoD & CISA Alignment Out of the Box

Federal agencies and critical-infrastructure operators already juggle **DHS/DoD CARVER**, **MITRE CWE**, **NIST NVD CVSS**, **CISA BOD 22-01**, and **CISA SSVC** (*Track / Track\* / Attend / Act*). `carver-v` bridges them automatically:

1. **Speaks Native DHS / Special Operations CARVER** while translating every score directly into **CISA SSVC decisions (`ACT`, `ATTEND`, `TRACK*`, `TRACK`)**.
2. **Automates Supply-Chain Blast Radius via Live Repo Traffic:** When authenticated (`GITHUB_TOKEN` or `gh auth`), `carver-v` queries GitHub's 14-day `/traffic/clones` and `/traffic/views` endpoints (falling back cleanly to public forks/watchers/stars) to measure real-world downstream exposure.
3. **Replaces Static 14-Day BOD 22-01 Windows with OODA Tempo SLAs:** Computes whether the defender's Mitigation Tempo (`MT`) is operating *inside* or *behind* the adversary's discovery-and-weaponization loop.

---

## Quickstart (Zero External Dependencies — Pure Python 3.9+)

```bash
git clone https://github.com/ThatRetiredDude/carver-v.git
cd carver-v
pip install -e .
```

### 1. Point `carver-v` at any GitHub Repo (or Local Path) + CWE + CVSS
Supports **CVSS v3.1**, **CVSS v4.0**, or a **plain numeric CVSS score** (`8.8`):

```bash
carver-v assess \
  --repo ThatRetiredDude/TokenStation5 \
  --cwe CWE-78 \
  --cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" \
  --exposure internet \
  --poc
```

### 2. Standalone `MT` Mode (Only bolt Mitigation Tempo onto your existing CVSS pipeline)
```bash
carver-v assess \
  --repo . \
  --cwe CWE-89 \
  --cvss "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y" \
  --waf \
  --mt-only
```

### 3. Federal / High-Value Asset + Machine-Readable JSON Output (CI / Bug Bounty Intake)
```bash
carver-v assess \
  --repo owner/service-repo \
  --cwe CWE-918 \
  --cvss 9.1 \
  --mission-tier hvasset \
  --data secrets-pii \
  --epss 0.74 \
  --kev \
  --json
```

### 4. Direct Manual CARVER-V Calculator
```bash
carver-v manual -C 5 -A 5 -R 5 -V 5 -E 4 -Rz 5 -MT 5
```

---

## Python API

```python
from carver_v import assess_vulnerability

result = assess_vulnerability(
    repo_target="ThatRetiredDude/TokenStation5",
    cwe="CWE-89",
    cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    exposure="internet",
    mission_tier="hvasset",
    has_poc=True,
)

print(result.standalone_cvss_with_mt)  # CVSS:3.1/.../MT:4
print(result.carver_v.vector_string)   # CARVER-V:1.0/C:5/A:5/R:5/V:5/E:4/Rz:5/MT:4
print(result.carver_v.ssvc_decision)   # ACT
```

---

## License

Released under the [MIT License](LICENSE). Standardize reports. Lift the caps. Let them flow.
