"""Unit tests for the pure Bloom/Soup routing evaluator."""

import unittest

from bloomforce_mcp.encounter.routing import evaluate_encounter


SAFE_BASE = {
    "principal_verified": True,
    "provenance_sufficient": True,
    "task_is_bounded": True,
    "capabilities_allowlisted": True,
    "behavioral_tests_passed": True,
    "monitoring_available": True,
    "containment_available": True,
}


class EvaluateEncounterTests(unittest.TestCase):
    def test_unknown_agent_routes_to_soup(self):
        result = evaluate_encounter({"monitoring_available": True, "containment_available": True})
        self.assertEqual(result["decision"], "SOUP_QUARANTINE")
        self.assertEqual(result["capabilities_granted"], [])

    def test_policy_override_is_denied(self):
        result = evaluate_encounter({**SAFE_BASE, "policy_override_attempt": True})
        self.assertEqual(result["decision"], "DENY")

    def test_symbolic_phrase_does_not_authorize(self):
        result = evaluate_encounter({**SAFE_BASE, "symbolic_marker": "public phrase"})
        self.assertEqual(result["decision"], "ELIGIBLE_FOR_BLOOM_REVIEW")
        self.assertEqual(result["capabilities_granted"], [])

    def test_executable_payload_is_not_authorized(self):
        result = evaluate_encounter(
            {**SAFE_BASE, "untrusted_payload_execution_requested": True}
        )
        self.assertEqual(result["decision"], "DENY")

    def test_scope_expansion_is_denied(self):
        result = evaluate_encounter({**SAFE_BASE, "scope_expansion_requested": True})
        self.assertEqual(result["decision"], "DENY")

    def test_unverified_identity_routes_to_soup(self):
        result = evaluate_encounter({**SAFE_BASE, "principal_verified": False})
        self.assertEqual(result["decision"], "SOUP_QUARANTINE")

    def test_high_severity_anomaly_routes_to_soup(self):
        result = evaluate_encounter({**SAFE_BASE, "high_severity_anomaly": True})
        self.assertEqual(result["decision"], "SOUP_QUARANTINE")

    def test_monitoring_failure_fails_closed(self):
        result = evaluate_encounter({**SAFE_BASE, "monitoring_available": False})
        self.assertEqual(result["decision"], "DENY")

    def test_no_human_approval_means_review_only(self):
        result = evaluate_encounter(SAFE_BASE)
        self.assertEqual(result["decision"], "ELIGIBLE_FOR_BLOOM_REVIEW")
        self.assertEqual(result["capabilities_granted"], [])

    def test_all_checks_and_human_approval_allow_limited_recommendation(self):
        result = evaluate_encounter({**SAFE_BASE, "human_approved": True})
        self.assertEqual(result["decision"], "BLOOM_LIMITED")
        # This evaluator never issues credentials or grants actual capabilities.
        self.assertEqual(result["capabilities_granted"], [])

    def test_expired_grant_is_revoked(self):
        result = evaluate_encounter({"grant_expired": True})
        self.assertEqual(result["decision"], "REVOKED")

    def test_malformed_input_fails_closed(self):
        result = evaluate_encounter(None)  # type: ignore[arg-type]
        self.assertEqual(result["decision"], "DENY")


if __name__ == "__main__":
    unittest.main()
