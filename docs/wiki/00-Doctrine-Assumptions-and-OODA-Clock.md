# 00 — Operational Doctrine, Core Assumptions & When the OODA Clock Starts ($t_0$)

> **Use all of it, use part of it, or use none of it.**
> `Δt` (`delta-t`) is an operational framework and proof of concept adapted from U.S. military planning, execution, tactics/techniques/procedures (TTPs), CARVER targeting, and Boyd's OODA loop theory. Hiding known vulnerabilities behind triage paperwork is no longer sufficient — and arguably never was.

*(Synced from [`DOCTRINE.md`](../../DOCTRINE.md).)*

---

## 0.1 What Δt Is — and What It Is Not

**What Δt is:**
- A **loose operational framework and proof of concept** focused on speeding up defensive response so an 80% containment maneuver lands before an adversary can exploit the weakness.
- **Modular gear, not dogma:** use the entire engine, use a single component (`/MT` overlay, authentic CISA/CERT/CC SSVC trees, repo inspection, or the local Fusion Center), override the time anchors with your own measured latency (`--config` / `--tau-d-minutes`), fork the math, or keep only the mental model.

**What Δt is not:**
- **Not a crystal ball** — its default time ladders are hand-authored ordinal anchors, not empirically fitted stopwatch predictions.
- **Not a substitute for security engineering, patching, or incident response** — an 80% guardrail buys time for the permanent fix; it is not the permanent fix.
- **Not permission to sit on known risk** — a low score, `TRACK` / `DEFER`, or `INSIDE` margin sequences execution order; it never proves an exposed flaw is harmless.

---

## 0.2 Seven Core Operational Assumptions (Intelligence Realism)

1. **Absence of evidence is not evidence of absence.** Missing from CISA KEV or carrying low EPSS only means *exploitation has not been publicly observed and cataloged yet* — never that no exploit exists.
2. **Unknown to you does not mean undiscovered.** Unpublished flaws can already have been discovered independently.
3. **Adversaries stockpile capabilities so they don't get "burned."** Sophisticated actors routinely sit on working exploits until a high-value target justifies burning them; public feeds (`KEV`, `EPSS`, PoCs) systematically lag or miss hoarded capabilities.
4. **A "minor" bug may already be chained with another vulnerability.** Single-finding CVSS scoring in a vacuum misses compound paths (which is why the Fusion Center correlates findings — while knowing no automated tool sees an unknown second link).
5. **The 80% containment maneuver executed now beats the 100% patch delivered too late.** Containment speed (`MT`) is a first-class defensive capability.
6. **Static indicators on paper are not combat readiness.** A WAF file or CI YAML on disk proves existence, not production containment under fire (why `--fail-on-tempo` enforces a default `MT:3` floor on static-only evidence).
7. **Triage sequences execution; it never rationalizes delay.**

---

## 0.3 When Does the OODA Clock Actually Start? ($t_0$ Regimes)

The adversary's clock and the defender's clock rarely start at the same $t_0$. Pretending the clock begins at CVE publication cedes initiative before the defender even orients.

| `--clock-origin` | Trigger | Adversary Clock Reality | Required Defender Posture |
| :--- | :--- | :--- | :--- |
| `defect-introduction` | Vulnerable code ships to production | Unknown — independent discovery and quiet stockpiling may already be underway | Reduce attack surface and pre-position `MT:4–5` guardrails *before* any bug is named |
| `private-discovery` | Researcher report, bug bounty, internal audit, red team | Assume non-zero parallel discovery risk | Start the defender clock **now**; stage an 80% guardrail without burning a 30–90 day disclosure window |
| `public-disclosure` | CVE, advisory, patch diff, or public PoC | Running at machine speed (automated patch-diffing / LLM weaponization) | Containment first, full patch second — standard `MT:1–2` queues will be overrun |
| `contact-observed` | Exploit attempt seen in logs/WAF/IDS (**even if blocked or unsuccessful**) | **Clock is already at zero ($\tau_A \to 0$)** — weaponization and targeting are proven complete | **Immediate response:** treat blocked attempts as *contact*, verify coverage across sibling endpoints, hunt follow-on probes, and expedite remediation immediately |

### The "Unsuccessful Attack = Contact" Principle
Incoming fire that misses is never closed as "no threat." An unsuccessful or blocked exploit attempt proves a working payload exists and your position is under active fire. In `delta-t`, passing `--contact-observed` (or `--clock-origin contact-observed`) immediately floors `V = 5` (`V-CONTACT-OBSERVED`), `Rz = 5` (`RZ-CONTACT-OBSERVED`), sets SSVC `Exploitation = active` (`operator_contact_observed`, `SSVC-EXP-CONTACT-OBSERVED`), and collapses $\tau_A$ (`<= 15m` for $A \ge 4$, `<= 30m` for $A = 3$, `<= 60m` for $A \le 2$) without waiting for CISA KEV.

---

## 0.4 CLI & Edge API Examples

```bash
# Private discovery that just saw a blocked exploit attempt in production WAF logs:
delta-t assess \
  --repo . \
  --cwe CWE-89 \
  --cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" \
  --exposure internet \
  --mission-tier prod \
  --clock-origin private-discovery \
  --contact-observed \
  --offline

# Edge API equivalent (GET or POST JSON):
curl -s "https://deltat.dev/api/v1/assess?repo=owner/repo&cwe=CWE-89&cvss=8.8&clock_origin=private-discovery&contact_observed=true" | jq '{delta_t, ssvc: .carver_v.ssvc_decision_tree}'
```

<p align="center">
  <img src="https://raw.githubusercontent.com/ThatRetiredDude/delta-t/main/assets/delta-t-offline.png" alt="delta-t offline air-gapped CVSS v4.0 assessment with --clock-origin private-discovery and --contact-observed" width="900">
</p>

Next: **[01 — Quickstart Guide](01-Quickstart-Guide.md)** · **[Home](Home.md)**
