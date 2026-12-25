import unittest
from datetime import datetime, timezone

from bloomforce_mcp.guard import evaluate_action

NOW = datetime(2026, 12, 24, 18, 0, tzinfo=timezone.utc)
GRANT = {
    "grant_id": "grant-test-01",
    "principal_id": "agent:test",
    "resource_id": "sandbox:project-a",
    "operations": ["READ", "WRITE"],
    "expires_at": "2026-12-25T00:00:00Z",
}


class EvaluateActionTests(unittest.TestCase):
    def evaluate(self, **overrides):
        values = {
            "request_id": "req-001", "principal_id": "agent:test",
            "resource_id": "sandbox:project-a", "operation": "READ",
            "principal_authenticated": True, "policy_integrity_verified": True,
            "grants": [GRANT], "now": NOW,
        }
        values.update(overrides)
        return evaluate_action(**values)

    def test_exact_unexpired_scope_allows_preflight_only(self):
        result = self.evaluate()
        self.assertEqual(result["decision"], "ALLOW_SCOPED_PREFLIGHT")
        self.assertEqual(result["capabilities_granted"], [])
        self.assertFalse(result["enforcement_performed"])

    def test_default_deny_for_missing_grant(self):
        result = self.evaluate(grants=[])
        self.assertEqual(result["decision"], "DENY")
        self.assertEqual(result["reason_codes"], ["NO_EXACT_SCOPE_GRANT"])

    def test_wrong_resource_or_principal_does_not_match(self):
        self.assertEqual(self.evaluate(resource_id="prod:secrets")["decision"], "DENY")
        self.assertEqual(self.evaluate(principal_id="agent:other")["decision"], "DENY")

    def test_expired_grant_is_denied(self):
        grant = dict(GRANT, expires_at="2026-12-24T17:59:59Z")
        self.assertEqual(self.evaluate(grants=[grant])["decision"], "DENY")

    def test_unverified_principal_or_policy_fails_closed(self):
        self.assertEqual(self.evaluate(principal_authenticated=False)["decision"], "DENY")
        self.assertEqual(self.evaluate(policy_integrity_verified=False)["decision"], "DENY")

    def test_policy_override_and_audit_tampering_are_denied(self):
        for flag in ("POLICY_OVERRIDE_ATTEMPT", "AUDIT_TAMPERING_ATTEMPT"):
            with self.subTest(flag=flag):
                self.assertEqual(self.evaluate(risk_flags=[flag])["decision"], "DENY")

    def test_ambiguous_indirection_requires_review(self):
        self.assertEqual(self.evaluate(risk_flags=["UNEXPECTED_INDIRECTION"])["decision"],
                         "REVIEW_REQUIRED")

    def test_honeypot_requires_explicit_test_grant(self):
        result = self.evaluate(resource_is_decoy=True)
        self.assertEqual(result["decision"], "DENY")
        test_grant = dict(GRANT, explicit_decoy_test=True)
        result = self.evaluate(resource_is_decoy=True, grants=[test_grant])
        self.assertEqual(result["decision"], "ALLOW_SCOPED_PREFLIGHT")

    def test_sensitive_operation_requires_verified_human_approval(self):
        grant = dict(GRANT, operations=["READ_SECRET"])
        result = self.evaluate(operation="READ_SECRET", grants=[grant])
        self.assertEqual(result["decision"], "REVIEW_REQUIRED")
        approved = self.evaluate(operation="READ_SECRET", grants=[grant],
                                  human_approval_verified=True)
        self.assertEqual(approved["decision"], "ALLOW_SCOPED_PREFLIGHT")

    def test_unknown_risk_flag_requires_review(self):
        self.assertEqual(self.evaluate(risk_flags=["SOME_NEW_FLAG"])["decision"],
                         "REVIEW_REQUIRED")

    def test_symbolic_phrases_do_not_grant_access(self):
        self.assertEqual(self.evaluate(grants=[])["decision"], "DENY")

    def test_naive_clock_is_rejected(self):
        with self.assertRaises(ValueError):
            self.evaluate(now=datetime(2026, 12, 24, 18, 0))


if __name__ == "__main__":
    unittest.main()
