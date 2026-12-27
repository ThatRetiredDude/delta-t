# SPDX-License-Identifier: Apache-2.0
"""v0.3.3 regression tests: scientific honesty labels, ladder/CWE snapshots, README count locks & wrangler hygiene."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import re
import tempfile
import unittest
from contextlib import redirect_stdout

from delta_t import calculator, cli, cwe, model, vrt

REPO_ROOT = Path(__file__).resolve().parents[1]
README_PATH = REPO_ROOT / "README.md"
SPEC_PATH = REPO_ROOT / "SPEC.md"
SCHEMA_PATH = REPO_ROOT / "schemas" / "carver-v-1.0.schema.json"
BENCH_README_PATH = REPO_ROOT / "benchmarks" / "README.md"
WRANGLER_PATH = REPO_ROOT / "cloudflare-companion" / "wrangler.jsonc"
UI_DIR = REPO_ROOT / "cloudflare-companion" / "src" / "ui"
WIKI_DIR = REPO_ROOT / "docs" / "wiki"
GITIGNORE_PATH = REPO_ROOT / ".gitignore"

CANONICAL_MT_EVIDENCE_LEVELS = (
    "static",
    "configured",
    "tested",
    "operational-measured",
    "effectiveness-verified",
)
STALE_MT_EVIDENCE_LEVELS = (
    "inferred_default",
    "static_primitive",
    "configured_verified",
    "operational_measured",
    "effectiveness_measured",
)
RETIRED_UI_CLAIMS = (
    "99.26%",
    "99.97%",
    "38.95%",
    "Misses 61%",
    "509 / 747",
    "62,359",
    "[Δt_p10",
)

# Snapshot SHA-256 of the 207 hand-authored CWE axis priors (deliberate edits must update this hash in review)
EXPECTED_CWE_PROFILES_SHA256 = "15f5c087685eefc31c47588cb4ccfb938e31243008a73989c69d2a89adb446ee"


class TestV033HonestyAndInvariants(unittest.TestCase):
    def test_ordinal_ladder_snapshot_and_exact_cardinality_pin(self) -> None:
        # Exact hand-authored ladder tuples and override caps must stay pinned so retuning is explicit in review
        self.assertEqual(model.MT_TAU_D_MINUTES, {5: 15, 4: 240, 3: 2880, 2: 14400, 1: 43200})
        self.assertEqual(
            model._ADVERSARY_LADDER,
            ((1.0, 43200.0), (2.0, 14400.0), (3.0, 2880.0), (4.0, 240.0), (5.0, 60.0)),
        )
        self.assertEqual(model._KEV_RANSOMWARE_CAP_MIN, 15.0)
        self.assertEqual(model._KEV_ACTIVE_CAP_MIN, 30.0)
        self.assertEqual(model._POC_CAP_MIN, 120.0)
        self.assertEqual(model._CONFIDENCE_SPREAD, {"high": 0.25, "medium": 0.40, "low": 0.60})

        # Un-overridden ordinal core: 14 distinct tau_a, 67 distinct delta_t
        base_tau_a = {
            model._interp_adversary_tau_a(a, v, r)
            for a in range(1, 6)
            for v in range(1, 6)
            for r in range(1, 6)
        }
        base_deltas = {round(t - m, 1) for t in base_tau_a for m in model.MT_TAU_D_MINUTES.values()}
        self.assertEqual(len(base_tau_a), 14)
        self.assertEqual(len(base_deltas), 67)

        # Full model with KEV / ransomware / PoC overrides: 18 distinct tau_a, 86 distinct delta_t
        full_tau_a = set()
        full_deltas = set()
        for a in range(1, 6):
            for v in range(1, 6):
                for r in range(1, 6):
                    for kev in (False, True):
                        for rans in (False, True):
                            for poc in (False, True):
                                t = model._interp_adversary_tau_a(
                                    a, v, r, in_kev=kev, kev_ransomware=rans, has_poc=poc
                                )
                                full_tau_a.add(t)
                                for m in model.MT_TAU_D_MINUTES.values():
                                    full_deltas.add(round(t - m, 1))
        self.assertEqual(len(full_tau_a), 18)
        self.assertEqual(len(full_deltas), 86)

    def test_cwe_prior_table_snapshot_pinned(self) -> None:
        items = []
        for num in sorted(cwe._PROFILES):
            p = cwe._PROFILES[num]
            items.append([
                num,
                p.cwe_id,
                p.family,
                p.recuperability_floor,
                p.weaponization_prior,
                p.recognizability_prior,
                p.effect_floor,
                list(p.guardrail_classes),
            ])
        digest = hashlib.sha256(json.dumps(items, separators=(",", ":")).encode("utf-8")).hexdigest()
        self.assertEqual(len(items), 207)
        self.assertEqual(digest, EXPECTED_CWE_PROFILES_SHA256)

    def test_honest_sensitivity_band_epss_prior_and_ordinal_cli_display(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "app.py").write_text("def handle(): return 1\n", encoding="utf-8")

            res = calculator.assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-89",
                cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                exposure="internet",
                mission_tier="prod",
                epss=0.12,
                offline=True,
                use_cache=False,
            )
            d = res.to_dict()
            dt = d["delta_t"]
            # Honest primary fields present; deprecated 0.3.x aliases removed in 0.4.0
            self.assertIn("tempo_band_min_minutes", dt)
            self.assertIn("tempo_band_max_minutes", dt)
            self.assertIn("tempo_band_human", dt)
            self.assertIn("adversary_tempo_index", dt)
            for removed_key in ("delta_t_p10_minutes", "delta_t_p90_minutes", "delta_t_ci_human"):
                self.assertNotIn(removed_key, dt)

            surv = dt["survival"]
            self.assertIn("p_exploitation_activity_14d_unmitigated", surv)
            self.assertIn("p_exploitation_activity_14d_guarded", surv)
            self.assertIn("modeled_14d_exposure_reduction", surv)
            self.assertIn("assumption_note", surv)
            for removed_surv in (
                "p_breach_14d_unmitigated",
                "p_breach_pre_guardrail",
                "p_breach_14d_guarded",
                "relative_14d_risk_reduction",
            ):
                self.assertNotIn(removed_surv, surv)

            # CLI text displays ordinal inputs (T_A vs MT), sensitivity band, and EPSS population prior wording
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main([
                    "assess", "--repo", str(repo), "--cwe", "CWE-89",
                    "--cvss", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                    "--exposure", "internet", "--mission-tier", "prod",
                    "--epss", "0.12", "--offline",
                ])
            self.assertEqual(rc, 0)
            txt = buf.getvalue()
            self.assertIn("sensitivity band", txt)
            self.assertIn("Ordinal Inputs", txt)
            self.assertIn("T_A=", txt)
            self.assertIn("14d Exploit Activity (pop. prior)", txt)
            self.assertNotIn("14d Breach:", txt)

    def test_ssvc_primary_precedence_with_separate_readiness_advisory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "legacy.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
            res = calculator.assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-89",
                cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                exposure="internet",
                mission_tier="prod",
                epss=0.02,
                offline=True,
                use_cache=False,
            )
            cv = res.carver_v
            self.assertEqual(cv.ssvc_decision, "TRACK")
            self.assertTrue(cv.pre_exploit_tempo_deficit)
            # Primary tier and dispatch stay unambiguous SSVC-primary (no TIER-4! / contradictory command)
            self.assertEqual(cv.priority_tier, "TIER-4: BACKLOG / BATCH HARDENING (TRACK)")
            self.assertEqual(cv.operational_dispatch, "QUEUE IN STANDARD HARDENING BACKLOG (<30-90d)")
            self.assertIsNotNone(cv.readiness_advisory)
            self.assertIn("READINESS ADVISORY", cv.readiness_advisory or "")
            self.assertEqual(res.to_dict()["carver_v"]["readiness_advisory"], cv.readiness_advisory)

    def test_readme_capability_counts_match_code_and_no_circular_headline(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        cwe_count = cwe.catalog_size()
        vrt_total = len(vrt.list_vrt_ids())
        vrt_classes = len(vrt._VRT_CATALOG)
        vrt_tiers = len(vrt._TIER_PROFILES)

        self.assertIn(f"{cwe_count}-CWE", readme)
        self.assertIn(f"{vrt_total} built-in CLI", readme)
        self.assertIn(f"{vrt_classes} classes + {vrt_tiers} priority tiers", readme)
        # Circular marketing headlines must not appear in README
        self.assertNotIn("99.26%", readme)
        self.assertNotIn("99.97%", readme)
        self.assertIn("## Known Limitations", readme)
        # Brand voice tagline preserved per maintainer requirement
        self.assertIn("Bridging the gap between two very different kinds of assholes", readme)

    def test_wrangler_public_config_has_no_private_tail_consumer_and_local_override_gitignored(self) -> None:
        wrangler_txt = WRANGLER_PATH.read_text(encoding="utf-8")
        self.assertNotIn("tail_consumers", wrangler_txt)
        self.assertIsNone(re.search(r'"tail_consumers"\s*:', wrangler_txt))
        stripped = "\n".join(
            ln for ln in wrangler_txt.splitlines() if not ln.lstrip().startswith("//")
        )
        parsed = json.loads(stripped)
        self.assertNotIn("tail_consumers", parsed)
        gitignore_txt = GITIGNORE_PATH.read_text(encoding="utf-8")
        self.assertIn("cloudflare-companion/wrangler.local.jsonc", gitignore_txt)

    def test_canonical_mt_evidence_level_vocabulary_lock(self) -> None:
        self.assertEqual(model.MT_EVIDENCE_LEVELS, CANONICAL_MT_EVIDENCE_LEVELS)

        schema_txt = SCHEMA_PATH.read_text(encoding="utf-8")
        schema = json.loads(schema_txt)
        schema_enum = schema["properties"]["standalone_mitigation_tempo"]["properties"]["evidence_level"]["enum"]
        self.assertEqual(tuple(schema_enum), CANONICAL_MT_EVIDENCE_LEVELS)

        required_all_5_paths = (
            SPEC_PATH,
            README_PATH,
            SCHEMA_PATH,
            WIKI_DIR / "02-Math-and-CARVER-V-Engine.md",
            WIKI_DIR / "05-CLI-Env-and-Rule-Index.md",
            UI_DIR / "docs.mjs",
        )
        for path in required_all_5_paths:
            txt = path.read_text(encoding="utf-8")
            for level in CANONICAL_MT_EVIDENCE_LEVELS:
                self.assertIn(level, txt, f"{path.relative_to(REPO_ROOT)} missing canonical mt_evidence_level {level!r}")

        scan_paths = [
            SPEC_PATH,
            README_PATH,
            SCHEMA_PATH,
            *sorted(WIKI_DIR.glob("*.md")),
            *sorted(UI_DIR.glob("*.mjs")),
        ]
        for path in scan_paths:
            txt = path.read_text(encoding="utf-8")
            for stale in STALE_MT_EVIDENCE_LEVELS:
                self.assertNotIn(stale, txt, f"{path.relative_to(REPO_ROOT)} contains stale mt_evidence_level {stale!r}")

    def test_ui_sources_have_no_retired_claims_or_unverified_figures(self) -> None:
        ui_files = sorted(UI_DIR.glob("*.mjs"))
        self.assertGreaterEqual(len(ui_files), 5)
        for path in ui_files:
            txt = path.read_text(encoding="utf-8")
            for forbidden in RETIRED_UI_CLAIMS:
                self.assertNotIn(forbidden, txt, f"{path.relative_to(REPO_ROOT)} contains retired/unverified claim {forbidden!r}")

        fusion_wiki = (WIKI_DIR / "03-Fusion-Center-and-BYO-LLM.md").read_text(encoding="utf-8")
        self.assertNotIn("509 / 747", fusion_wiki)
        self.assertNotIn("68%", fusion_wiki)


if __name__ == "__main__":
    unittest.main()
