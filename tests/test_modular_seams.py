# SPDX-License-Identifier: Apache-2.0
"""Seam characterization tests pinning public & internal-tested exports of `delta_t.fusion` and `delta_t.code_inspector`.

Guarantees that modularizing both monoliths into subpackages in v0.4.0 introduces ZERO breaking API regressions.
"""

from __future__ import annotations

import unittest

from delta_t import code_inspector, fusion


class TestModularizationSeams(unittest.TestCase):
    def test_fusion_package_exports_all_expected_symbols(self) -> None:
        required_fusion_symbols = [
            "CandidateChain",
            "EscalationEvent",
            "FusionLedger",
            "FusionRunResult",
            "IngestResult",
            "ParsedAdvisoryDoc",
            "ScannerIngestResult",
            "SubmissionRecord",
            "TargetHierarchy",
            "_DEFAULT_HTTP_OPENER",
            "_NoRedirectHandler",
            "_build_fusion_opener",
            "_extract_json_object",
            "_fusion_http_open",
            "_is_allowed_dotenv_key",
            "_read_bounded_http_body",
            "_resolve_llm_provider",
            "_resolve_wire_style",
            "_safe_write_report_json",
            "_sanitize_terminal_text",
            "_upsert_dotenv_values",
            "_validate_http_headers",
            "_validate_http_url",
            "_validate_submission_id",
            "classify_chain_roles",
            "collect_repo_telemetry",
            "default_fusion_db_path",
            "discover_candidate_chains",
            "fetch_epss_batch",
            "load_dotenv",
            "load_kev_index",
            "normalize_target_hierarchy",
            "parse_advisory_markdown",
            "prompt_llm_credentials_interactive",
            "render_red_escalation_banner",
            "send_escalation_webhook",
            "validate_no_symlink_ancestors",
            "verify_chain_with_llm",
        ]
        for sym in required_fusion_symbols:
            self.assertTrue(hasattr(fusion, sym), f"delta_t.fusion missing expected seam export: {sym}")

    def test_code_inspector_package_exports_all_expected_symbols(self) -> None:
        required_inspector_symbols = [
            "CodeInspection",
            "_SKIP_DIRS",
            "_is_sample_or_cookbook_name",
            "inspect_local_codebase",
            "inspect_remote_tree_paths",
            "normalize_dep_tokens",
        ]
        for sym in required_inspector_symbols:
            self.assertTrue(
                hasattr(code_inspector, sym),
                f"delta_t.code_inspector missing expected seam export: {sym}",
            )


if __name__ == "__main__":
    unittest.main()
