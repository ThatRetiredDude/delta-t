# AGENTS.md — Contributor, Coding-Agent & Maintainer Rules (`delta-t`)

This file defines the non-negotiable engineering, security, branching, and release rules for human contributors, automated coding agents, and maintainers working in `ThatRetiredDude/delta-t`.

---

## 1. Branching, CI & Release Model (`dev` → `main` → Release)

- **Never push directly to `main` or force-push `main`.** `main` is protected against force-pushes, deletion, and failing CI checks.
- **All day-to-day work targets `dev`** (or a feature/fix branch opened as a PR into `dev`).
- Every push to `dev` and every PR runs the full 7-job cross-OS CI matrix ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):
  - `ubuntu-latest` — Python `3.10`, `3.11`, `3.12`, `3.13`
  - `macos-latest` — Python `3.12`
  - `windows-latest` — Python `3.12`
  - `Dev Lint (ruff) & Coverage Ratchet (>=80%)`
- **Merging `dev` → `main` triggers [`.github/workflows/release.yml`](.github/workflows/release.yml):**
  - The workflow reads `version` from [`pyproject.toml`](pyproject.toml) and verifies it matches [`src/delta_t/_version.py`](src/delta_t/_version.py) (fails closed on mismatch).
  - If tag `v<version>` does **not** exist yet, the workflow runs the 7-job CI matrix, builds `delta_t-<ver>-py3-none-any.whl` + `.tar.gz` + `SHA256SUMS.txt` + SLSA Build Provenance Attestation, tags `v<version>`, updates the floating `v0` GitHub Action tag, publishes a GitHub Release (`prerelease: true` while `< 1.0.0`), and automatically updates `Formula/delta-t.rb` in `ThatRetiredDude/homebrew-tap` via the repo-scoped `HOMEBREW_TAP_DEPLOY_KEY` SSH deploy key.
  - If tag `v<version>` **already exists** (e.g., docs-only or internal merges), the release job skips cleanly without failing.

---

## 2. Hard Architectural Invariants (Contributors & Agents)

1. **100% Zero External Runtime Dependencies (Python `>=3.10` Stdlib Only):**
   - `src/delta_t/*.py` MUST ONLY import Python `>=3.10` standard library modules (`pyproject.toml` MUST keep zero runtime `dependencies`).
   - Verified automatically by `tests/test_v030_upgrades.py` (`test_version_is_030_pre_beta_and_zero_non_stdlib_imports`).
2. **Pre-Beta Versioning (`< 1.0.0`):**
   - Keep `pyproject.toml`, `src/delta_t/_version.py`, `CITATION.cff`, `SPEC.md`, and `cloudflare-companion/wrangler.jsonc` (`APP_VERSION`) synchronized on version bumps. Do not bump to `1.0.0` without explicit maintainer sign-off.
3. **Zero Default Phone-Home & Fail-Closed AI:**
   - Core CLI commands MUST NOT send telemetry or contact `deltat.dev` unless explicitly opted in (`--intel-mirror` / `--telemetry`).
   - Fusion Center (`ingest` / `fuse`) MUST stay fail-closed: only LLM-verified chains (`confidence >= threshold`, finite non-boolean numeric) may rewrite `v1 → v2` or fire Bold Red Escalation Alerts. `--offline` MUST perform zero outbound network calls (including auto-fusion LLM/webhook calls).
4. **Cross-OS Portability (Linux, macOS, Windows):**
   - Always specify `encoding="utf-8"` on file reads/writes and `subprocess.run(..., encoding="utf-8", errors="replace")` whenever capturing output that may contain Unicode (`Δ`, `τ`, `ρ`, `λ`, `η`).
   - Gate POSIX-only `chmod`/`st_mode` bit assertions (`0o600`/`0o700`) with `if os.name == "posix":` in tests (NTFS reports `0o666`/`0o777`).
   - Never create test filenames containing `\n`, `:`, `|`, `<`, `>` on Windows; use `Path.as_uri()` when importing local JS modules in Node ESM test harnesses.
5. **Licensing & Attribution:**
   - Apache-2.0 across the repo (`NOTICE`, `LICENSE`, `CITATION.cff`). Preserve BSD-2-Clause attribution for FIRST.org CVSS v4.0 MacroVector tables in `src/delta_t/cvss4_tables.py` and `cloudflare-companion/src/engine_data.mjs`.

---

## 3. Security Invariants (Mandatory Review Gate)

- **No secrets, tokens, or PII in git:** Never commit `.env`, API keys, Cloudflare tokens, private Worker/tail-consumer names, or local `/Users/...` paths. (`.env`, `.wrangler/`, and `cloudflare-companion/wrangler.local.jsonc` are gitignored.)
- **Timestamp / Clock Note for Automated Reviewers:** Repository commits and benchmark runs dated December 2026 reflect the live wall-clock date of authorship — not clock skew or future-dating.
- **HTTP / SSRF / Redirect Hygiene:**
  - Every outbound URL in Python MUST pass `_validate_http_url()` (HTTP/HTTPS only, no `FileHandler`/`FTPHandler`, blocking cloud metadata hosts and link-local/metadata IPs including octal/decimal/hex/IPv6-mapped encodings).
  - Never forward credentials (`Authorization`, `apiKey`, `x-api-key`, `x-goog-api-key`, custom auth headers) across cross-origin 3xx redirects; disable redirects on POST requests.
- **Filesystem & Symlink Safety:**
  - All CLI/Action file exports (`--sarif-out`, `--vex-out`, `--html-out`, `--export-html`, `.env` saves, cache writes, Fusion `.v1.json`/`.v2.json` writes) MUST refuse symlinks (including ancestor symlinks) and use `O_NOFOLLOW` / atomic `os.replace()` with strict `0o600` perms for sensitive files (`fusion.db`, `.env`, cache).
  - Implicit `.env` auto-loading MUST enforce the key allowlist (`DELTA_T_*` + LLM keys), reject `0644`/foreign-owned CWD `.env` on POSIX, and never auto-load implicit CWD `.env` on Windows.
  - `.delta-t.toml` configuration overrides MUST NEVER be auto-loaded from untrusted scanned repositories; configuration files load **only** when explicitly specified via `--config <path>` (or `config_path`), and explicit CLI/API/Action flags ALWAYS override `--config`.
- **XSS / Injection Prevention:**
  - Escape 100% of dynamic text/attributes in `html_report.py` (`html.escape(..., quote=True)` + script-JSON `<` → `\u003c`), `worker.mjs` / `ui/*.mjs` (`escapeXml` / `escHtml`), Markdown comments (`_escape_markdown_cell`), and terminal output (`_sanitize_terminal_text`).
  - Keep strict `CSP`, `HSTS`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY` on all `deltat.dev` HTML responses, and `Content-Disposition: attachment` + `sandbox` CSP + `Cache-Control: no-store` (no wildcard CORS) on `/api/v1/vault/*`.
- **Parser DoS Resistance:**
  - Bound all file and HTTP body reads; validate nested JSON types with `isinstance(..., dict/list)`; avoid nested-quantifier regexes (ReDoS) and unbounded recursion on untrusted ASTs.

---

## 4. Required Local Verification Before Opening a PR

Run all checks locally before pushing to `dev` or opening a PR:

```bash
# 1. Full Python unit, adversarial, and security test suite
PYTHONPATH=src python3 -m unittest discover -s tests -v

# 2. Cloudflare Worker syntax check (if touching cloudflare-companion/)
node --check cloudflare-companion/src/worker.mjs

# 3. Verify zero untracked secrets or stray files
git status -s
```

- When adding CLI flags, output fields, or scoring rules, update:
  - [`schemas/carver-v-1.0.schema.json`](schemas/carver-v-1.0.schema.json) (if assessment JSON changes)
  - [`README.md`](README.md) & [`docs/wiki/`](docs/wiki/Home.md) (keep `.md` extensions inside `docs/wiki/` so both GitHub repo browsing and `scripts/sync_github_wiki.py` work).
- Keep the opening tagline in `README.md` intact (protected by `tests/test_cycle2_regressions.py`).

---

## 5. Maintainer Runbook

### Cutting a New Release (`dev` → `main`)
1. On `dev`, bump `version` in `pyproject.toml`, `src/delta_t/_version.py`, `CITATION.cff`, `SPEC.md`, and `cloudflare-companion/wrangler.jsonc` (`APP_VERSION`).
2. Open a PR from `dev` → `main` and wait for all 6 cross-OS CI matrix jobs to pass green.
3. Merge the PR into `main`. `.github/workflows/release.yml` will automatically verify CI, build `.whl` / `.tar.gz` / `SHA256SUMS.txt`, attach SLSA provenance, tag `v<version>` + `v0`, publish the GitHub Pre-release, and auto-update `Formula/delta-t.rb` in `ThatRetiredDude/homebrew-tap` via `HOMEBREW_TAP_DEPLOY_KEY`.

### Syncing Docs to GitHub Wiki
```bash
python3 scripts/sync_github_wiki.py
```

### Deploying the `https://deltat.dev` Cloudflare Companion
```bash
cd cloudflare-companion
# Validate public config (no private tail consumers):
npx wrangler deploy --dry-run
# Maintainer production deploy (ALWAYS pass -c wrangler.local.jsonc so gitignored private tail consumers are preserved):
npx wrangler deploy -c wrangler.local.jsonc
```
*(Do **NOT** run bare `npx wrangler deploy` for maintainer production deploys, because the tracked public `wrangler.jsonc` omits gitignored private tail consumers and bare deploys would drop them. Never commit secrets or private tail-consumer service names to `wrangler.jsonc`; keep private overrides in gitignored `wrangler.local.jsonc` and manage `VAULT_ACCESS_KEY` / `GITHUB_TOKEN` exclusively via `wrangler secret put`.)*

### Updating Homebrew Formula Manually (if `HOMEBREW_TAP_TOKEN` is not configured)
Update `Formula/delta-t.rb` in `ThatRetiredDude/homebrew-tap` with the new `v<version>.tar.gz` URL and SHA-256 from the GitHub Release, then verify with `brew upgrade ThatRetiredDude/tap/delta-t && delta-t --help`.
