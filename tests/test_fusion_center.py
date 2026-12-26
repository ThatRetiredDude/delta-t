"""Comprehensive unit & CLI integration tests for the LLM-gated Δt (delta-t) Fusion Center."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from delta_t.cli import main as cli_main
from delta_t.cvss import parse_cvss
from delta_t.fusion import (
    FusionLedger,
    ROLE_CREDENTIAL_LEAK,
    ROLE_ENTRY_PIVOT,
    ROLE_GUARD_BYPASS,
    ROLE_TERMINAL_SINK,
    classify_chain_roles,
    load_dotenv,
    normalize_target_hierarchy,
    parse_advisory_markdown,
    prompt_llm_credentials_interactive,
    render_red_escalation_banner,
)

_LLM_ENV_KEYS = (
    "DELTA_T_LLM_PROVIDER",
    "DELTA_T_LLM_STYLE",
    "DELTA_T_LLM_URL",
    "DELTA_T_LLM_API_KEY",
    "DELTA_T_LLM_MODEL",
    "DELTA_T_LLM_EFFORT",
    "DELTA_T_LLM_MAX_TOKENS",
    "DELTA_T_LLM_TEMPERATURE",
    "DELTA_T_LLM_TIMEOUT",
    "DELTA_T_LLM_HEADERS",
    "DELTA_T_MIN_CHAIN_CONFIDENCE",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "DEEPSEEK_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OLLAMA_HOST",
)


def _mock_openai_response(viable: bool = True, confidence: float = 0.93, shared: str = "/v1/http/client") -> mock.MagicMock:
    fake_resp = mock.MagicMock()
    fake_resp.read.return_value = json.dumps({
        "choices": [{
            "message": {
                "content": json.dumps({
                    "handoff_viable": viable,
                    "confidence": confidence,
                    "shared_mechanism": shared if viable else "",
                    "attack_narrative": "SSRF redirects shared HTTP client to cross-origin bearer leak and admin hook.",
                })
            }
        }]
    }).encode("utf-8")
    fake_resp.__enter__.return_value = fake_resp
    return fake_resp


def _make_sample_repo(root: Path) -> Path:
    repo = root / "payments-api"
    (repo / "src").mkdir(parents=True)
    (repo / "pyproject.toml").write_text('[project]\nname = "payments-api"\nversion = "0.1.0"\n', encoding="utf-8")
    (repo / "src" / "app.py").write_text(
        "import hmac\nfrom fastapi import FastAPI\napp = FastAPI()\n"
        "@app.get('/oauth/callback')\ndef cb(token: str):\n    return {'jwt': token}\n",
        encoding="utf-8",
    )
    return repo


class TestFusionCenter(unittest.TestCase):
    def _clean_env(self) -> dict:
        return {k: v for k, v in os.environ.items() if k not in _LLM_ENV_KEYS}

    def test_hierarchy_normalization(self) -> None:
        h_gh = normalize_target_hierarchy("https://github.com/Anthropics/claude-code.git", surface="src/hooks.ts")
        self.assertEqual(h_gh.company, "anthropics")
        self.assertEqual(h_gh.app, "claude-code")
        self.assertEqual(h_gh.repo, "anthropics/claude-code")
        self.assertEqual(h_gh.surface, "src/hooks.ts")

        h_url = normalize_target_hierarchy("https://api.acme-payments.com/v2/oauth/callback", app="checkout")
        self.assertEqual(h_url.company, "acme-payments")
        self.assertEqual(h_url.app, "checkout")
        self.assertEqual(h_url.repo, "api.acme-payments.com")
        self.assertEqual(h_url.surface, "/v2/oauth/callback")

    def test_chain_role_classification(self) -> None:
        self.assertIn(
            ROLE_ENTRY_PIVOT,
            classify_chain_roles("CWE-918", parse_cvss("CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:L/SI:N/SA:N")),
        )
        self.assertIn(
            ROLE_CREDENTIAL_LEAK,
            classify_chain_roles("CWE-522", parse_cvss("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N")),
        )
        self.assertIn(
            ROLE_GUARD_BYPASS,
            classify_chain_roles("CWE-862", parse_cvss("CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:H/VA:N/SC:N/SI:N/SA:N")),
        )
        self.assertIn(
            ROLE_TERMINAL_SINK,
            classify_chain_roles("CWE-78", parse_cvss("CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")),
        )

    def test_fail_closed_without_llm_key_never_pops_off_v2(self) -> None:
        """Without an LLM key configured, Pass-1 math candidates MUST NOT rewrite v1->v2 or fire red alerts."""
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, self._clean_env(), clear=True):
            tmp_path = Path(tmp)
            repo_dir = _make_sample_repo(tmp_path)
            db_path = tmp_path / "no_llm.db"
            empty_env = tmp_path / ".env"
            empty_env.write_text("OPENAI_API_KEY=\nANTHROPIC_API_KEY=\n", encoding="utf-8")

            with FusionLedger(db_path) as ledger:
                ledger.ingest_submission(
                    repo_target=str(repo_dir),
                    submission_id="A1",
                    cwe="CWE-918",
                    cvss="CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:L/SI:N/SA:N",
                    offline=True,
                )
                r2 = ledger.ingest_submission(
                    repo_target=str(repo_dir),
                    submission_id="B1",
                    cwe="CWE-522",
                    cvss="CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:H/VI:N/VA:N/SC:L/SI:N/SA:N",
                    offline=True,
                    fuse_every=0,
                    env_file=empty_env,
                    interactive=False,
                )
                f_res = ledger.run_fusion(
                    scope_level="repo",
                    scope_value=r2.hierarchy.repo,
                    env_file=empty_env,
                    interactive=False,
                )
                self.assertGreaterEqual(f_res.candidate_chains_found, 1)
                self.assertEqual(f_res.verified_chains_committed, 0)
                self.assertEqual(len(f_res.escalations), 0)
                self.assertTrue(any("Blocked unverified v2 rewrite" in n for n in f_res.notes))

    def test_dotenv_loading_and_every_n_llm_verified_v2_escalation(self) -> None:
        """Loading BYO-API credentials from `.env` verifies chains via LLM and rewrites v1->v2 with Bold Red Alert."""
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, self._clean_env(), clear=True):
            tmp_path = Path(tmp)
            repo_dir = _make_sample_repo(tmp_path)
            db_path = tmp_path / "fusion.db"
            rep_dir = tmp_path / "reports"
            env_file = tmp_path / ".env"
            env_file.write_text(
                "# Local BYO-API config\n"
                'DELTA_T_LLM_URL="https://api.openai.com/v1/chat/completions"\n'
                "DELTA_T_LLM_API_KEY=sk-dotenv-test-key # inline comment\n"
                "DELTA_T_MIN_CHAIN_CONFIDENCE=0.80\n",
                encoding="utf-8",
            )
            load_dotenv(env_file)
            self.assertEqual(os.environ.get("DELTA_T_LLM_API_KEY"), "sk-dotenv-test-key")

            with FusionLedger(db_path) as ledger, mock.patch(
                "urllib.request.urlopen", return_value=_mock_openai_response(viable=True, confidence=0.92)
            ) as m_open:
                r1 = ledger.ingest_submission(
                    repo_target=str(repo_dir),
                    company="acme",
                    app="payments",
                    surface="/v1/webhook/preview",
                    submission_id="SUB-0001",
                    title="Internal URL Authority Redirect in Webhook Preview",
                    cwe="CWE-918",
                    cvss="CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:L/SI:N/SA:N",
                    offline=True,
                    fuse_every=3,
                    env_file=env_file,
                    report_dir=rep_dir,
                )
                self.assertIsNone(r1.auto_fusion)

                ledger.ingest_submission(
                    repo_target=str(repo_dir),
                    company="acme",
                    app="payments",
                    surface="/v1/http/client",
                    submission_id="SUB-0002",
                    title="Cross-Origin Redirect Forwards Bearer & Admin HMAC Headers",
                    cwe="CWE-522",
                    cvss="CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:H/VI:N/VA:N/SC:L/SI:N/SA:N",
                    offline=True,
                    fuse_every=3,
                    env_file=env_file,
                    report_dir=rep_dir,
                )

                r3 = ledger.ingest_submission(
                    repo_target=str(repo_dir),
                    company="acme",
                    app="payments",
                    surface="/v1/admin/export-hook",
                    submission_id="SUB-0003",
                    title="Privileged Export Hook Unsanitized Shell Execution",
                    cwe="CWE-78",
                    cvss="CVSS:4.0/AV:L/AC:L/AT:P/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                    offline=False,
                    fuse_every=3,
                    env_file=env_file,
                    report_dir=rep_dir,
                )
                self.assertTrue(m_open.called)
                assert r3.auto_fusion is not None
                self.assertGreaterEqual(r3.auto_fusion.verified_chains_committed, 2)
                self.assertGreaterEqual(len(r3.auto_fusion.escalations), 2)

                banner = render_red_escalation_banner(r3.auto_fusion.escalations, use_color=True)
                self.assertIn("\033[1;31m", banner)
                self.assertIn("REWRITTEN v1 -> v2", banner)

                v2_json = json.loads((rep_dir / "SUB-0001.v2.json").read_text(encoding="utf-8"))
                self.assertEqual(v2_json["fusion"]["revision"], 2)
                self.assertEqual(v2_json["fusion"]["verification_mode"], "llm-verified")
                self.assertEqual(v2_json["fusion"]["supersedes"], "SUB-0001:v1")

    def test_interactive_terminal_prompt_asks_for_endpoint_and_key_and_saves_dotenv(self) -> None:
        """If no LLM is set and the user runs Fusion Center in a terminal, it prompts for endpoint & key and saves .env (0600)."""
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, self._clean_env(), clear=True):
            tmp_path = Path(tmp)
            env_file = tmp_path / ".env"
            fake_in = io.StringIO("https://openrouter.ai/api/v1\nopenai-chat\nsk-or-terminal-entered-key\nhigh\ny\n")
            fake_out = io.StringIO()

            provider = prompt_llm_credentials_interactive(
                env_file=env_file,
                input_stream=fake_in,
                output_stream=fake_out,
            )
            self.assertEqual(provider, "custom")
            self.assertEqual(os.environ.get("DELTA_T_LLM_URL"), "https://openrouter.ai/api/v1/chat/completions")
            self.assertEqual(os.environ.get("DELTA_T_LLM_STYLE"), "openai-chat")
            self.assertEqual(os.environ.get("DELTA_T_LLM_EFFORT"), "high")
            self.assertEqual(os.environ.get("DELTA_T_LLM_API_KEY"), "sk-or-terminal-entered-key")
            self.assertTrue(env_file.is_file())
            saved_txt = env_file.read_text(encoding="utf-8")
            self.assertIn("DELTA_T_LLM_URL=https://openrouter.ai/api/v1/chat/completions", saved_txt)
            self.assertIn("DELTA_T_LLM_API_KEY=sk-or-terminal-entered-key", saved_txt)
            if os.name == "posix":
                mode = stat.S_IMODE(env_file.stat().st_mode)
                self.assertEqual(mode, 0o600)

    def test_anti_gaming_hitchhikers_readonly_traversal_and_llm_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {**self._clean_env(), "OPENAI_API_KEY": "sk-test-byo"}, clear=True
        ):
            tmp_path = Path(tmp)
            repo_dir = _make_sample_repo(tmp_path)
            db_path = tmp_path / "antigame.db"
            with FusionLedger(db_path) as ledger:
                # 1. Low hitchhiker + High sink + Read-only traversal + PATH exec sink -> 0 Pass-1 candidates (0 LLM calls!)
                ledger.ingest_submission(
                    repo_target=str(repo_dir),
                    submission_id="HITCH-L2",
                    surface="tools/cache.py",
                    cwe="CWE-250,CWE-377",
                    cvss="CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
                    offline=True,
                )
                ledger.ingest_submission(
                    repo_target=str(repo_dir),
                    submission_id="REAL-H1",
                    surface="grader/runner.py",
                    cwe="CWE-250,CWE-59",
                    cvss="CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:L/SC:H/SI:L/SA:N",
                    offline=True,
                )
                ledger.ingest_submission(
                    repo_target=str(repo_dir),
                    submission_id="READONLY-M4",
                    surface="declarative/apply.go",
                    cwe="CWE-22,CWE-59",
                    cvss="CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:P/VC:H/VI:N/VA:L/SC:N/SI:N/SA:N",
                    offline=True,
                )
                ledger.ingest_submission(
                    repo_target=str(repo_dir),
                    submission_id="PATH-EXEC-M2",
                    surface="cmd/open_file.go",
                    cwe="CWE-426",
                    cvss="CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:A/VC:H/VI:H/VA:N/SC:H/SI:N/SA:N",
                    offline=True,
                )
                with mock.patch("urllib.request.urlopen", side_effect=AssertionError("Should be pruned before LLM")):
                    res = ledger.run_fusion(llm_provider="openai")
                    self.assertEqual(res.candidate_chains_found, 0)
                    self.assertEqual(res.verified_chains_committed, 0)

                # 2. Disjoint candidate pair rejected by LLM (`handoff_viable=False`) or low confidence (`0.40 < 0.75`)
                ledger.ingest_submission(
                    repo_target=str(repo_dir),
                    submission_id="SSRF-A",
                    cwe="CWE-918",
                    cvss="CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:L/SI:N/SA:N",
                    offline=True,
                )
                ledger.ingest_submission(
                    repo_target=str(repo_dir),
                    submission_id="LEAK-B",
                    cwe="CWE-522",
                    cvss="CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:N/VA:N/SC:L/SI:N/SA:N",
                    offline=True,
                )
                with mock.patch(
                    "urllib.request.urlopen", return_value=_mock_openai_response(viable=True, confidence=0.45)
                ):
                    low_conf_res = ledger.run_fusion(llm_provider="openai")
                    self.assertEqual(low_conf_res.verified_chains_committed, 0)
                    self.assertEqual(len(low_conf_res.escalations), 0)

    def test_blind_advisory_strip_chains_and_cli_fail_on_escalation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {**self._clean_env(), "OPENAI_API_KEY": "sk-cli-test"}, clear=True
        ):
            tmp_path = Path(tmp)
            repo_dir = _make_sample_repo(tmp_path)
            db_path = tmp_path / "cli_fusion.db"

            adv1 = tmp_path / "M1.md"
            adv1.write_text(
                "# M1: Missing Tool Allowlist in MCP Dispatcher\n\n"
                "## Title Summary\nForwards arbitrary tool names to privileged server.\n\n"
                "## Vulnerability Rating Taxonomy\n"
                "- **VRT:** `Broken Access Control (P3 — Medium)`\n"
                "- **CWE:** `CWE-862 (Missing Authorization)`\n"
                "- **CVSS 4.0:** `6.1 (Medium)` — `CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:H/VA:L/SC:N/SI:N/SA:N`\n"
                f"- **Affected Repository:** {repo_dir}\n"
                "- **Affected Component:** `runner/client.py`\n\n"
                "## Exploit Chain & Compound Impact\n"
                "- **Intra-Repo Chain (`CHAIN-SECRET-01` — Compound Severity: High; with `M2`):** Secret hint!\n",
                encoding="utf-8",
            )
            parsed = parse_advisory_markdown(adv1, strip_chains=True)
            self.assertGreater(parsed.stripped_chain_lines, 0)
            self.assertNotIn("CHAIN-SECRET-01", parsed.summary)

            adv2 = tmp_path / "M2.md"
            adv2.write_text(
                "# M2: Root Symlink File Read in Image Branch\n\n"
                "## Title Summary\nReads symlinks as root and returns base64 file bytes.\n\n"
                "## Vulnerability Rating Taxonomy\n"
                "- **VRT:** `File Inclusion (P3 — Medium)`\n"
                "- **CWE:** `CWE-59 / CWE-200`\n"
                "- **CVSS 4.0:** `6.8 (Medium)` — `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:L/SI:N/SA:N`\n"
                f"- **Affected Repository:** {repo_dir}\n"
                "- **Affected Component:** `tools/edit.py`\n",
                encoding="utf-8",
            )

            buf1 = io.StringIO()
            with mock.patch("sys.stdout", buf1):
                rc1 = cli_main([
                    "ingest", "--db", str(db_path), "--from-advisory", str(adv1),
                    "--repo", str(repo_dir), "--id", "M1", "--strip-chains",
                    "--offline", "--fuse-every", "2", "--non-interactive", "--no-banner",
                ])
            self.assertEqual(rc1, 0)

            buf2 = io.StringIO()
            with mock.patch("sys.stdout", buf2), mock.patch(
                "urllib.request.urlopen", return_value=_mock_openai_response(viable=True, confidence=0.95, shared="MCP server")
            ):
                rc2 = cli_main([
                    "ingest", "--db", str(db_path), "--from-advisory", str(adv2),
                    "--repo", str(repo_dir), "--id", "M2", "--strip-chains",
                    "--fuse-every", "2", "--fail-on-escalation",
                    "--non-interactive", "--color", "always", "--no-banner",
                ])
            self.assertEqual(rc2, 3)
            out2 = buf2.getvalue()
            self.assertIn("\033[1;31m", out2)
            self.assertIn("REWRITTEN v1 -> v2", out2)

    def test_wire_styles_anthropic_proxy_openai_responses_gemini_and_deepseek_reasoner(self) -> None:
        """Verify decoupled wire styles (`anthropic`, `openai-responses`, `gemini`), custom URLs, effort levels, and DeepSeek R1 `<think>` parsing."""
        from delta_t.fusion import discover_candidate_chains, verify_chain_with_llm

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo_dir = _make_sample_repo(tmp_path)
            db_path = tmp_path / "styles.db"
            with FusionLedger(db_path) as ledger, mock.patch.dict(os.environ, self._clean_env(), clear=True):
                ledger.ingest_submission(
                    repo_target=str(repo_dir),
                    submission_id="S1",
                    cwe="CWE-918",
                    cvss="CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:L/SI:N/SA:N",
                    offline=True,
                )
                ledger.ingest_submission(
                    repo_target=str(repo_dir),
                    submission_id="S2",
                    cwe="CWE-522",
                    cvss="CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:H/VI:N/VA:N/SC:L/SI:N/SA:N",
                    offline=True,
                )
                recs = ledger._load_scope_records("repo", ledger.query_ledger()["submissions"][0]["repo"])
                cand = discover_candidate_chains(recs, scope_level="repo", scope_value=recs[0].repo)[0]

                # 1. Anthropic wire style on a custom gateway URL with effort='high' (Extended Thinking budget=4096)
                os.environ["ANTHROPIC_API_KEY"] = "sk-ant-test"
                ant_resp = mock.MagicMock()
                ant_resp.read.return_value = json.dumps({
                    "content": [
                        {"type": "thinking", "thinking": "Checking call graph { foo: 1 }..."},
                        {"type": "text", "text": json.dumps({
                            "handoff_viable": True,
                            "confidence": 0.91,
                            "shared_mechanism": "Shared HttpClient redirect",
                            "attack_narrative": "SSRF drives redirect header leak.",
                        })},
                    ]
                }).encode("utf-8")
                ant_resp.__enter__.return_value = ant_resp
                with mock.patch("urllib.request.urlopen", return_value=ant_resp) as m_ant:
                    ok, _, err = verify_chain_with_llm(
                        cand,
                        provider="anthropic",
                        llm_url="https://gateway.internal.example/anthropic",
                        llm_style="anthropic",
                        llm_effort="high",
                    )
                    self.assertTrue(ok, err)
                    req_obj = m_ant.call_args[0][0]
                    self.assertEqual(req_obj.full_url, "https://gateway.internal.example/anthropic/v1/messages")
                    sent = json.loads(req_obj.data.decode("utf-8"))
                    self.assertEqual(sent["thinking"], {"type": "enabled", "budget_tokens": 4096})
                    self.assertGreaterEqual(sent["max_tokens"], 5120)
                    self.assertNotIn("temperature", sent)

                # 2. OpenAI `/v1/responses` wire style with effort='medium'
                os.environ.pop("ANTHROPIC_API_KEY", None)
                os.environ["OPENAI_API_KEY"] = "sk-oai-resp"
                resp_api_mock = mock.MagicMock()
                resp_api_mock.read.return_value = json.dumps({
                    "output": [
                        {"type": "reasoning", "summary": []},
                        {"type": "message", "content": [{"type": "output_text", "text": json.dumps({
                            "handoff_viable": True,
                            "confidence": 0.88,
                            "shared_mechanism": "webhook client",
                            "attack_narrative": "Confirmed via Responses API.",
                        })}]},
                    ]
                }).encode("utf-8")
                resp_api_mock.__enter__.return_value = resp_api_mock
                with mock.patch("urllib.request.urlopen", return_value=resp_api_mock) as m_resp:
                    ok, _, err = verify_chain_with_llm(
                        cand,
                        provider="openai",
                        llm_style="openai-responses",
                        llm_effort="medium",
                    )
                    self.assertTrue(ok, err)
                    req_obj = m_resp.call_args[0][0]
                    self.assertEqual(req_obj.full_url, "https://api.openai.com/v1/responses")
                    sent = json.loads(req_obj.data.decode("utf-8"))
                    self.assertEqual(sent["reasoning"], {"effort": "medium"})
                    self.assertNotIn("temperature", sent)

                # 3. DeepSeek R1 (`DEEPSEEK_API_KEY` + effort='high' -> `deepseek-reasoner` + `<think>{braces}</think>` stripping)
                os.environ.pop("OPENAI_API_KEY", None)
                os.environ["DEEPSEEK_API_KEY"] = "sk-ds-test"
                ds_mock = mock.MagicMock()
                ds_mock.read.return_value = json.dumps({
                    "choices": [{
                        "message": {
                            "reasoning_content": "Inspecting code { int x = 0; }...",
                            "content": (
                                "<think>Wait, let us check if (client != null) { followRedirect(); }</think>\n"
                                '{"handoff_viable": true, "confidence": 0.96, '
                                '"shared_mechanism": "HttpClientHandler", "attack_narrative": "DeepSeek R1 verified."}'
                            ),
                        }
                    }]
                }).encode("utf-8")
                ds_mock.__enter__.return_value = ds_mock
                with mock.patch("urllib.request.urlopen", return_value=ds_mock) as m_ds:
                    ok, _, err = verify_chain_with_llm(
                        cand,
                        provider="auto",
                        llm_effort="high",
                    )
                    self.assertTrue(ok, err)
                    req_obj = m_ds.call_args[0][0]
                    self.assertEqual(req_obj.full_url, "https://api.deepseek.com/chat/completions")
                    sent = json.loads(req_obj.data.decode("utf-8"))
                    self.assertEqual(sent["model"], "deepseek-reasoner")
                    self.assertGreaterEqual(sent["max_tokens"], 4096)
                    self.assertNotIn("temperature", sent)
                    self.assertNotIn("reasoning_effort", sent)

                # 4. Gemini Thinking (`x-goog-api-key` header, zero key leaked in query string!)
                os.environ.pop("DEEPSEEK_API_KEY", None)
                os.environ["GEMINI_API_KEY"] = "AIza-test-secret"
                gem_mock = mock.MagicMock()
                gem_mock.read.return_value = json.dumps({
                    "candidates": [{
                        "content": {
                            "parts": [
                                {"thought": True, "text": "Internal thought { ignore: true }"},
                                {"text": '{"handoff_viable": true, "confidence": 0.90, "shared_mechanism": "oauth", "attack_narrative": "Gemini verified."}'},
                            ]
                        }
                    }]
                }).encode("utf-8")
                gem_mock.__enter__.return_value = gem_mock
                with mock.patch("urllib.request.urlopen", return_value=gem_mock) as m_gem:
                    ok, _, err = verify_chain_with_llm(
                        cand,
                        provider="gemini",
                        llm_effort="low",
                    )
                    self.assertTrue(ok, err)
                    req_obj = m_gem.call_args[0][0]
                    self.assertNotIn("AIza-test-secret", req_obj.full_url)
                    self.assertEqual(req_obj.get_header("X-goog-api-key"), "AIza-test-secret")
                    sent = json.loads(req_obj.data.decode("utf-8"))
                    self.assertEqual(sent["generationConfig"]["thinkingConfig"], {"thinkingBudget": 1024})


if __name__ == "__main__":
    unittest.main()
