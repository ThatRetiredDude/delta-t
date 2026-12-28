# 03 — Δt Fusion Center & BYO-API LLM Chain Verifier

[← Math & CARVER-V Engine](02-Math-and-CARVER-V-Engine.md) · [Back to Wiki Home](Home.md) · [Next: CI/CD, Batch & Cloudflare →](04-CI-CD-Batch-and-Cloudflare-Companion.md)

## Table of Contents
- [3.1 Why Single-Finding Triage Misses Compound Chains](#31-why-single-finding-triage-misses-compound-chains)
- [3.2 4-Tier Asset Scope Hierarchy (`company → app → repo → surface`)](#32-4-tier-asset-scope-hierarchy-company--app--repo--surface)
- [3.3 Fail-Closed 3-Step Chain Sandwich](#33-fail-closed-3-step-chain-sandwich)
- [3.4 Chain Roles, 8 Catalyst Transitions & Anti-Gaming Rules](#34-chain-roles-8-catalyst-transitions--anti-gaming-rules)
- [3.5 Where All to Set Your LLM Endpoint & API Key (6 Precedence Tiers)](#35-where-all-to-set-your-llm-endpoint--api-key-6-precedence-tiers)
- [3.6 Decoupled Wire Styles (`openai-chat`, `openai-responses`, `anthropic`, `gemini`)](#36-decoupled-wire-styles-openai-chat-openai-responses-anthropic-gemini)
- [3.7 DeepSeek (`deepseek-chat` & `deepseek-reasoner`) & Reasoning Effort (`--llm-effort`)](#37-deepseek-deepseek-chat--deepseek-reasoner--reasoning-effort---llm-effort)
- [3.8 Immutable `v1 → v2+` Report Rewrites, Bold Red Alerts & Webhooks](#38-immutable-v1--v2-report-rewrites-bold-red-alerts--webhooks)
- [3.9 SQLite Ledger Schema (`fusion.db` → Cloudflare `D1` Portable)](#39-sqlite-ledger-schema-fusiondb--cloudflare-d1-portable)

---

## 3.1 Why Single-Finding Triage Misses Compound Chains

Single-finding vulnerability queues score each submission in isolation, missing compound exploit chains where individually moderate (`P3`, `AT:P`, `SSVC: TRACK`) flaws combine across the same application surface into a high-impact (`SSVC: ATTEND` / `ACT`) compromise.

Third-party triage desks typically score Submission `#1` (an internal URL-authority SSRF, `AT:P`) in isolation as `Medium`, then days later score Submission `#5` (a cross-origin redirect `Authorization` header leak, `AT:P`) in isolation — missing that Submission `#1` satisfies Submission `#5`'s precondition (`AT:P → AT:N`) on the exact same HTTP client.

The **Δt Fusion Center** (`delta-t ingest`, `delta-t fuse`, `delta-t ledger`) solves this locally with **zero mandatory cloud dependencies** using a deterministic `$0` CWE/CVSS prefilter paired with a fail-closed BYO-LLM verification sandwich.

---

## 3.2 4-Tier Asset Scope Hierarchy (`company → app → repo → surface`)

Every ingested finding is normalized into four hierarchical scopes matching how bug-bounty platforms (Bugcrowd, HackerOne) and internal AppSec teams group assets:

```text
company / org          (e.g., "acme-corp", "anthropics", "openai")
 └── app / program     (e.g., "checkout-suite" — enables cross-repo chaining within one application)
      └── repo / host  (e.g., "acme-corp/payments-api" or "api.acme-corp.com")
           └── surface (e.g., "/v1/oauth/callback" or "src/http/client.py")
```

- `delta-t ingest` supports single findings, Markdown advisories (`--from-advisory`, with optional `--strip-chains`), and **entire multi-finding scanner/SBOM reports (`--from-scanner trivy-results.json`)** — auto-extracting `company`, `repo`, and `surface` from GitHub URLs, local `.git/config` remotes, or HTTPS endpoint URLs, and accepting explicit `--company`, `--app`, `--repo`, `--surface`, and `--ssvc-role coordinator|deployer` overrides.
- Users choose which hierarchy tier triggers automatic batch fusion via `--fuse-scope surface|repo|app|company` and `--fuse-every N` (default `N=5`; `1` = real-time on every submission; `0` = manual `delta-t fuse` only), and can export a self-contained dark-mode **Executive HTML Fusion Dossier** via `delta-t ledger --export-html fusion-dossier.html`.

---

## 3.3 Fail-Closed 3-Step Chain Sandwich

> [!IMPORTANT]
> **"LLM Decides the Link, Math Decides the Score."**
> Unverified heuristics **never** rewrite a `v1` report or trigger a Bold Red Escalation Alert, and the LLM **never** chooses CVSS or CARVER-V numbers.

```mermaid
flowchart TD
    S0["New Submission Ingested -> Immutable v1 Stored in SQLite"] --> Q{"Pending >= --fuse-every N\nor manual delta-t fuse?"}
    Q -->|"No"| W["Wait for Next Submission"]
    Q -->|"Yes"| P1["Step 1: $0 Anti-Gaming CWE + CVSS Math Prefilter (<5ms)"]
    P1 -->|"0 Plausible Pairs"| R0["Reset Counter (v1 Untouched)"]
    P1 -->|"K Candidate Pairs"| P2["Step 2: Mandatory BYO-API LLM Semantic Proof (.env / Terminal)"]
    P2 -->|"No Key / Error / Confidence < 0.75 / Disjoint Code"| FC["Fail Closed (0 v2 Rewrites, 0 Red Alerts)"]
    P2 -->|"handoff_viable=true & confidence >= 0.75"| P3["Step 3: Deterministic FIRST.org CVSS + CARVER-V Re-Score"]
    P3 -->|"Compound Risk Worsened"| V2["Write v2 (Superseding v1) + BOLD RED ESCALATION ALERT"]
```

---

## 3.4 Chain Roles, 8 Catalyst Transitions & Anti-Gaming Rules

### Four Deterministic Chain Roles
1. **`ENTRY_PIVOT`:** SSRF (`CWE-918`), Open Redirect (`CWE-601`), XSS (`CWE-79`), CSRF (`CWE-352`), CSWSH (`CWE-1385`), Permissive CORS (`CWE-942`), Request Smuggling (`CWE-444`), CRLF Header Splitting (`CWE-113`), Confused Deputy (`CWE-441`).
2. **`GUARD_BYPASS`:** Missing/Incorrect Auth & AuthZ (`CWE-287/306/862/863`), IDOR (`CWE-639`), Failing Open (`CWE-636`), Signature/Origin Verification (`CWE-345/346/347`), Path Traversal & Symlink Escape (`CWE-22/59/61/73`), Race/TOCTOU (`CWE-362/367`).
3. **`CREDENTIAL_LEAK`:** Sensitive Data/Token/Env/Log/Cookie Disclosure (`CWE-200/201/209/312/319/522/532/538/552/798`).
4. **`TERMINAL_SINK`:** OS/Code/Eval/SQL/Template/Deserialization Injection (`CWE-77/78/88/89/94/502/917/1336`), Privilege Escalation (`CWE-250/266/269/271`), Unverified Code Download (`CWE-494`), Memory Corruption (`CWE-119/120/121/122/416/787`), and SSRF-amplifiable Resource Sinks (`CWE-409/770/789`).

### Eight Directed Catalyst Transitions
- `CHAIN-PIVOT-TO-LEAK` (`ENTRY_PIVOT ──► CREDENTIAL_LEAK`)
- `CHAIN-PIVOT-TO-SINK` (`ENTRY_PIVOT ──► TERMINAL_SINK`)
- `CHAIN-PIVOT-TO-BYPASS` (`ENTRY_PIVOT ──► GUARD_BYPASS`)
- `CHAIN-LEAK-TO-SINK` (`CREDENTIAL_LEAK ──► TERMINAL_SINK`)
- `CHAIN-LEAK-TO-BYPASS` (`CREDENTIAL_LEAK ──► GUARD_BYPASS`)
- `CHAIN-BYPASS-TO-SINK` (`GUARD_BYPASS ──► TERMINAL_SINK`)
- `CHAIN-BYPASS-TO-LEAK` (`GUARD_BYPASS ──► CREDENTIAL_LEAK`)
- `CHAIN-MULTI-BYPASS` (`GUARD_BYPASS ──► GUARD_BYPASS` with complementary High `C`+`I` or `AV:N → AV:L` bridge)

### Hard Anti-Gaming Invariants
- **No `Low` Coattail Hitchhiking:** A `Low` (`CVSS < 4.0`) finding without High `C/I/A` cannot hitchhike upstream or downstream onto an existing `High` finding via synthetic `SC/SI` scope tags; real precondition barrier collapse (`AV`, `PR`, `AT:P → AT:N`, `AC:H → AC:L`) or complementary High `C`+`I` synthesis is mandatory.
- **Read-Only Traversal Cannot Drive Write Sinks:** A read-only filesystem traversal (`VI:N` / `I:N`) is barred from directly driving write-dependent execution sinks (e.g. `CWE-426` `$PATH` binary planting).
- **Network-Bridge Restriction:** Only genuine network/origin pivots (`SSRF`, `CSWSH`, `CORS`, `Open Redirect`, `Missing Auth`) can promote a downstream `AV:L` sink to `AV:N`.
- **Prompt-Injection Sandboxing:** All submission titles and summaries sent to the LLM are wrapped inside `<UNTRUSTED_FINDING_DATA>` tags with strict data-only instructions, and the LLM cannot supply scores.

---

## 3.5 Where All to Set Your LLM Endpoint & API Key (6 Precedence Tiers)

From highest precedence to lowest:
1. **CLI Flags (`ingest` / `fuse`):** `--llm-url <url>`, `--llm <provider>`, `--llm-style <style>`, `--llm-model <model>`, `--llm-effort <level>`
2. **Active Shell Environment Variables:** `export DELTA_T_LLM_URL=...`, `export DEEPSEEK_API_KEY=...`, etc.
3. **Explicit `--env-file <path>`:** Custom dotenv file passed on the command line
4. **Current Working Directory `.env`:** `./.env`
5. **Package / Repository Root `.env`:** `<delta-t-root>/.env`
6. **Global User Config & Interactive Terminal Fallback:** `~/.config/delta-t/.env`, followed by an **interactive terminal prompt** (if running in a TTY without `--non-interactive`) that asks for your endpoint/provider, wire style, hidden API key (`getpass`), and effort level, and offers to save them to `.env` with `chmod 0600` owner-only permissions.

---

## 3.6 Decoupled Wire Styles (`openai-chat`, `openai-responses`, `anthropic`, `gemini`)

Because corporate gateways (Cloudflare AI Gateway, LiteLLM, AWS Bedrock/Vertex proxies, OpenRouter, vLLM) can host any model behind any URL, `delta-t` **decouples wire protocol style (`--llm-style` / `DELTA_T_LLM_STYLE`) from endpoint URL (`--llm-url` / `DELTA_T_LLM_URL`)**:

| `--llm-style` | HTTP Endpoint Pattern | Auth Header | Response Parser |
| :--- | :--- | :--- | :--- |
| `openai-chat` | `POST .../v1/chat/completions` (or `/chat/completions`) | `Authorization: Bearer <key>` | `choices[0].message.content` (+ `<think>` brace-safe strip) |
| `openai-responses` | `POST .../v1/responses` | `Authorization: Bearer <key>` | `output_text` or non-reasoning `output[].content[].text` |
| `anthropic` | `POST .../v1/messages` | `x-api-key: <key>` + `anthropic-version: 2023-06-01` | `content[]` blocks where `type == "text"` (skips `thinking` blocks) |
| `gemini` | `POST .../v1beta/models/{model}:generateContent` | `x-goog-api-key: <key>` (never leaked in URL query string!) | `candidates[0].content.parts[]` where `thought != true` |

Need custom proxy authentication headers (e.g. Cloudflare AI Gateway)? Set `DELTA_T_LLM_HEADERS='{"cf-aig-authorization":"Bearer ..."}'` in `.env`.

---

## 3.7 DeepSeek (`deepseek-chat` & `deepseek-reasoner`) & Reasoning Effort (`--llm-effort`)

`delta-t` includes first-class handling for **DeepSeek** (`--llm deepseek` or `DEEPSEEK_API_KEY`) as well as reasoning/thinking models across OpenAI, Anthropic, Gemini, and local Ollama:

- **DeepSeek Dual-Protocol Support:**
  - Default (`--llm-style openai-chat` / `auto`): targets `https://api.deepseek.com/chat/completions`
  - Anthropic style (`--llm deepseek --llm-style anthropic`): targets `https://api.deepseek.com/anthropic/v1/messages`
- **Automatic Reasoning Effort Adaptation (`--llm-effort auto|none|low|medium|high|max`):**
  - **DeepSeek:** `low..max` automatically selects **`deepseek-reasoner`**, raises `max_tokens >= 4096` and `timeout >= 60s` so Chain-of-Thought (`reasoning_content`) never truncates the JSON payload, omits unsupported `temperature` / `reasoning_effort` fields, and strips `<think>...</think>` blocks (even when `<think>` contains code snippets with `{}` curly braces — protecting local Ollama/vLLM `deepseek-r1` too!). `none`/`auto` uses fast **`deepseek-chat`**.
  - **Anthropic:** `low..max` enables Extended Thinking `thinking: {"type": "enabled", "budget_tokens": 1024..8192}`, auto-expands `max_tokens >= budget + 1024`, and omits `temperature` per Anthropic API rules.
  - **OpenAI:** `low..max` sets `reasoning_effort` (`openai-chat`) or `reasoning: {"effort": ...}` (`openai-responses`) and omits `temperature`.
  - **Gemini:** `none` sets `thinkingBudget: 0`; `low..max` sets `thinkingConfig: {"thinkingBudget": 1024..8192}`.

---

## 3.8 Immutable `v1 → v2+` Report Rewrites, Bold Red Alerts & Webhooks

When an LLM-verified chain worsens a participating submission's **`CVSS`**, **`CARVER-V`**, **`CISA SSVC`**, or **`OODA / Δt`**:
1. `v1` is **never deleted or silently overwritten** — it is marked `status: "superseded"`, `superseded_by: "SUB-0001:v2"`.
2. A new active **`v2` (or `vN`)** revision is written containing `chain_id`, `chained_with`, `v_diff` (`from` → `to` across all 5 metrics), and `audit_trail["FUSION"]`.
3. If `--report-dir ./reports` is set, `SUB-0001.v2.json` is exported alongside `SUB-0001.v1.json`.
4. `delta-t` prints a high-visibility **ANSI Bold Red (`\033[1;31m`) Escalation Banner** (or `[!CAUTION]` Markdown callout), posts a `#EF4444` alert payload to `--notify-webhook` / `DELTA_T_NOTIFY_WEBHOOK` (Slack, Discord, Teams, generic JSON), and exits with code **`3`** if `--fail-on-escalation` is enabled.

<p align="center">
  <img src="https://raw.githubusercontent.com/ThatRetiredDude/delta-t/main/assets/delta-t-fusion.png" alt="delta-t Fusion Center LLM-verified v1 to v2 exploit-chain escalation alert" width="900">
</p>

---

## 3.9 SQLite Ledger Schema (`fusion.db` → Cloudflare `D1` Portable)

Stored by default at `~/.local/share/delta-t/fusion.db` (override via `--db <path>` or `$XDG_DATA_HOME`), using WAL mode and pure SQLite DDL compatible 1:1 with **Cloudflare D1**:
- `submissions` — Canonical asset hierarchy (`company`, `app`, `repo`, `surface`), raw CWE/CVSS/VRT inputs, deterministic `chain_roles_json`, and `current_version`.
- `report_revisions` — Every immutable `v1..vN` JSON payload, active/superseded pointers, scores, and escalation triggers.
- `exploit_chains` — Verified directed chain edges (`chain_id`, `upstream_id`, `downstream_id`, `rule_id`, `llm_provider`, `confidence`, `compound_cvss_vector`, `narrative`).
- `scope_counters` — Per-scope pending submission counters powering `--fuse-every N`.
