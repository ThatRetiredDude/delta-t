"""Tests for AST/config code inspector and monorepo --path isolation."""

from pathlib import Path
import tempfile
import unittest

from delta_t.code_inspector import inspect_local_codebase


class TestCodeInspector(unittest.TestCase):
    def test_monorepo_subpath_isolation_and_traversal_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "test.yml").write_text(
                "jobs:\n  test:\n    steps:\n      - run: pytest\n      - run: wrangler deploy\n"
            )
            # Crown-jewel billing + auth service
            billing = root / "services" / "billing"
            billing.mkdir(parents=True)
            (billing / "Dockerfile").write_text("FROM python:3.12\nEXPOSE 8080\n")
            (billing / "stripe_checkout.py").write_text(
                "import stripe\nimport ldclient\nfrom fastapi import FastAPI, Depends\n"
                "app = FastAPI()\n@app.post('/pay')\ndef pay(user=Depends(lambda: None)):\n"
                "    if ldclient.get().variation('pay', {}, True):\n"
                "        return stripe.PaymentIntent.create(amount=100)\n"
                "    return user\n"
            )
            (billing / "tests").mkdir()
            (billing / "tests" / "test_checkout.py").write_text("def test_pay():\n    assert 1 == 1\n")

            # Benign docs / static helper in same monorepo
            docs_tool = root / "tools" / "static-site"
            docs_tool.mkdir(parents=True)
            (docs_tool / "render.py").write_text("def render_page(x): return str(x)\n")

            res_billing = inspect_local_codebase(root, subpath="services/billing")
            self.assertTrue(res_billing.has_ci_test_execution)
            self.assertTrue(res_billing.has_cd_deploy_pipeline)
            self.assertTrue(res_billing.has_verified_tests)
            self.assertEqual(res_billing.detected_archetype, "service")
            self.assertIn("payments-ledger", res_billing.crown_jewel_markers)
            self.assertIn("feature-flag", res_billing.verified_guardrail_classes)
            self.assertIn("app-middleware", res_billing.verified_guardrail_classes)

            # Scoped docs-site MUST NOT inherit billing's crown jewels or feature flags!
            res_docs = inspect_local_codebase(root, subpath="tools/static-site")
            self.assertEqual(res_docs.crown_jewel_markers, [])
            self.assertEqual(res_docs.verified_guardrail_classes, set())
            self.assertFalse(res_docs.has_verified_tests)
            # Repo-wide CI is still visible
            self.assertTrue(res_docs.has_ci_test_execution)

            # Path traversal outside repo root rejected
            with self.assertRaises(ValueError):
                inspect_local_codebase(root, subpath="../../etc")

    def test_detects_library_manifests_and_real_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text('[project]\nname = "my-crypto-lib"\n')
            (root / "k8s.yaml").write_text(
                "apiVersion: security.istio.io/v1beta1\nkind: AuthorizationPolicy\n---\nkind: NetworkPolicy\n"
            )
            (root / "src").mkdir()
            (root / "src" / "jwt_verify.py").write_text("import jwt\ndef verify(t): return jwt.decode(t)\n")

            res = inspect_local_codebase(root)
            self.assertIn(("pypi", "my-crypto-lib"), res.detected_packages)
            self.assertEqual(res.detected_archetype, "library")
            self.assertIn("gateway-auth", res.verified_guardrail_classes)
            self.assertIn("iam-egress", res.verified_guardrail_classes)
            self.assertIn("auth-identity", res.crown_jewel_markers)


if __name__ == "__main__":
    unittest.main()
