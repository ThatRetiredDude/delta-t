# Δt (`delta-t`) — Operational Doctrine, Core Assumptions & OODA Clock-Start ($t_0$)

> **Use all of it, use part of it, or use none of it.**
> `Δt` is a loose operational framework and proof of concept for compressing defensive reaction time against digital threats — born from U.S. military planning, execution, tactics/techniques/procedures (TTPs), targeting doctrine (CARVER), and Boyd's OODA loop theory. Hiding known risk behind a triage score or compliance queue is no longer sufficient — and arguably never was.

---

## 1. What This Is — and What This Is Not

### What Δt Is
- **An operational framework and proof of concept** built from real-world U.S. military planning and execution experience, not from legacy cybersecurity compliance orthodoxy.
- **A decision-support toolbox focused on tempo:** asking *"how fast can we get an 80% containment maneuver in place compared to how fast the threat can move?"* rather than stopping at a static severity label.
- **Modular by design:** adopt the whole engine, adopt a single piece (`/MT` overlay on CVSS, authentic CISA/CERT/CC SSVC trees, repository inspection, or the local Fusion Center), override the time ladders with your own measured deployment latency (`--config` / `--tau-d-minutes`), fork the math, or discard the code and keep the mental model.

### What Δt Is Not
- **Not a crystal ball.** It does not scientifically predict when a specific attacker will strike your environment. Its default time ladders (`MT_TAU_D_MINUTES` and `_ADVERSARY_LADDER`) are hand-authored ordinal operational anchors, not empirically fitted stopwatch distributions (see [`benchmarks/README.md`](benchmarks/README.md)).
- **Not a replacement for security engineering, patching, or incident response.** An 80% containment guardrail buys breathing room so you are not overrun while delivering the permanent fix; it is not the permanent fix.
- **Not permission to sit on known vulnerabilities.** A low score, a `TRACK` / `DEFER` label, or an `INSIDE` tempo margin is an execution-sequencing aid — never proof that an exposed flaw is harmless and never an excuse to hide vulnerabilities behind paperwork.

---

## 2. Core Operational Assumptions (Intelligence Realism)

Legacy vulnerability scoring quietly treats "not in a public threat feed" as "safe to wait." In adversarial operations, that assumption gets defenders overrun. `Δt` operates on seven explicit baseline assumptions:

1. **Absence of evidence is not evidence of absence.** A vulnerability missing from CISA KEV — or carrying a low FIRST EPSS score — only means *exploitation has not been publicly observed and cataloged yet*. It does **not** mean no exploit exists.
2. **Unknown to you does not mean undiscovered.** Just because a bug has not been published, assigned a CVE, or reported by a researcher does not mean an adversary has not already discovered it independently.
3. **Adversaries stockpile capabilities to avoid "burning" them.** Capable threat actors deliberately hold working exploits in reserve rather than spraying them broadly, waiting for high-value targets or decisive moments. Public feeds (`KEV`, `EPSS`, public PoCs) systematically lag — and for tightly held capabilities, completely miss — real adversary readiness.
4. **A "minor" bug may already be one link in an active exploit chain.** Scoring vulnerabilities one by one in a vacuum hides compound risk. A low-severity information leak, path traversal, or auth quirk may already be chained with another known or unknown flaw to reach full compromise. *(This is why the Fusion Center searches for multi-finding chains — while recognizing that no automated tool sees an unknown second link.)*
5. **The 80% containment maneuver executed now beats the 100% fix delivered too late.** Waiting weeks for an architectural rewrite while an exposed surface remains open cedes initiative to the adversary. Speed of *effective containment* (`MT`) is a primary defensive capability.
6. **Capabilities on paper are not combat readiness.** A WAF file, CI workflow, or runbook on disk only proves a primitive exists in source control — not that it contains the specific exploit path in production under pressure. Until tested and measured, treat static readiness conservatively (which is why `--fail-on-tempo` enforces a default `MT:3` safety floor on static-only evidence).
7. **Triage sets execution order, never permission to delay.** The purpose of triage is to speed up response to real digital threats, not to bury known weaknesses behind compliance SLAs until an attacker forces your hand.

---

## 3. When Does the OODA Clock Actually Start? ($t_0$ Doctrine)

A foundational weakness of conventional vulnerability management is pretending the clock starts when a CVE hits NVD or a scanner opens a ticket. In reality, **the adversary's clock and the defender's clock rarely share the same time-zero ($t_0$)** — and by the time public feeds update, the defender may already be behind the loop.

| Clock-Start Regime (`--clock-origin`) | What Actually Happened | Reality of the Adversary Clock | Required Defender Posture |
| :--- | :--- | :--- | :--- |
| **`defect-introduction`** *(code commit / release)* | Vulnerability enters production. | **Unknown — potentially already running.** Independent discovery and quiet stockpiling can begin immediately with zero external telemetry. | Reduce attack surface and pre-position rapid containment (`MT:4–5`) *before* a specific bug is ever named. |
| **`private-discovery`** *(researcher submission, bug bounty, internal audit, red team)* | Defender learns of the flaw ahead of public disclosure. | **Assume non-zero risk of parallel discovery.** You may hold a temporary head start — or you may not. | **Start the defender clock immediately.** Do not burn a 30–90 day coordinated-disclosure window waiting for a perfect patch before staging an 80% guardrail. |
| **`public-disclosure`** *(CVE, advisory, patch diff, public PoC)* | Flaw details or patch diff enter the open. | **Definitively running at machine speed.** Automated patch-diffing and LLM-assisted weaponization compress time-to-exploit from days to hours or minutes. | **Containment first, full patch second.** If `MT <= 2` (`10d–30d`), assume normal patch queues will be overrun unless an interim guardrail lands immediately. |
| **`contact-observed`** *(exploit attempt seen in logs/WAF/IDS — **even if unsuccessful!**)* | An attacker fired a payload against your perimeter or a peer. | **Clock is already at zero ($\tau_A \to 0$).** Weaponization is proven complete, your target is recognized, and active engagement is underway. | **Immediate response — never dismiss blocked attempts as noise.** Verify containment across every sibling path, hunt for follow-on probes, and expedite permanent remediation immediately. |

### The "Unsuccessful Attack = Contact" Principle
In military operations, incoming fire that misses is never closed as "blocked — low priority." It proves an adversary has a working weapon, has range on your position, and is actively engaging. Security teams routinely make the opposite mistake by closing blocked WAF or IDS exploit attempts as routine noise.

Under `Δt` doctrine, **an observed exploit attempt — successful or not — is contact.** The first shot may have bounced off a single header check, a stale offset, or one edge rule while leaving sibling endpoints or alternate encodings wide open. Waiting for CISA KEV to list the CVE — or waiting for an attempt to *succeed* — means ceding the OODA loop after contact has already been made.

---

## 4. How `delta-t` Operationalizes $t_0$ and Contact (`v0.4.4+`)

Every `assess`, `batch`, `manual`, GitHub Action, and `deltat.dev` Edge API run supports two explicit operational clock controls:

- **`--contact-observed`** (Edge API: `contact_observed=true`; Action: `contact-observed: "true"`):
  - Asserts that an exploit attempt has been observed in local/perimeter telemetry (**even if blocked or unsuccessful**).
  - Immediately sets `V = 5` (`V-CONTACT-OBSERVED`), `Rz = 5` (`RZ-CONTACT-OBSERVED`), forces SSVC `Exploitation = active` with `exploitation_source = "operator_contact_observed"` (`SSVC-EXP-CONTACT-OBSERVED`) without waiting for CISA KEV, and collapses $\tau_A$ (`<= 15m` when reachable $A \ge 4$, `<= 30m` when $A = 3$, `<= 60m` when $A \le 2$).
  - Honored cleanly under `--strict-ssvc` because it is explicit operator telemetry rather than an inferred default.
- **`--clock-origin`** (`unknown` | `defect-introduction` | `private-discovery` | `public-disclosure` | `contact-observed`):
  - Records when the defender's OODA clock started (`delta_t.clock_origin` and `inputs.extra_factors.clock_origin`).
  - Setting `--clock-origin contact-observed` automatically implies `--contact-observed`.
  - Pairing e.g. `--clock-origin private-discovery --contact-observed` preserves *when* you first learned of the flaw (`private-discovery`) while recording that active contact has now occurred (`contact_observed: true`).

```bash
# Example: researcher reported a bug yesterday (not in KEV, low/no EPSS),
# and today WAF logs show a blocked exploit attempt against production:
delta-t assess \
  --repo . \
  --cwe CWE-89 \
  --cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" \
  --exposure internet \
  --mission-tier prod \
  --clock-origin private-discovery \
  --contact-observed \
  --offline
```

See also: [`README.md`](README.md) · [`SPEC.md`](SPEC.md) · [`benchmarks/README.md`](benchmarks/README.md) · [`docs/wiki/Home.md`](docs/wiki/Home.md)
