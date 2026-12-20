import unittest

from bloomforce_mcp.core import assess_event


class AssessEventTests(unittest.TestCase):
    def assess(self, indicators=None, **overrides):
        values = {
            "event_id": "test-001",
            "source": "synthetic-test",
            "event_type": "synthetic_security_event",
            "indicators": indicators or [],
            "evidence_refs": ["fixture:test-001"],
            "source_confidence": "MODERATE",
        }
        values.update(overrides)
        return assess_event(**values)

    def test_benign_activity_is_eligible_for_existing_controls(self):
        result = self.assess(["BENIGN_ACTIVITY"])
        self.assertEqual(result["decision"], "BLOOM_ELIGIBLE_FOR_NORMAL_WORKFLOW")
        self.assertEqual(result["recommended_action"], "CONTINUE_EXISTING_CONTROLS")
        self.assertFalse(result["human_review_required"])

    def test_authenticated_expected_action_is_eligible(self):
        self.assertEqual(self.assess(["AUTHENTICATED_EXPECTED_ACTION"])["decision"], "BLOOM_ELIGIBLE_FOR_NORMAL_WORKFLOW")

    def test_every_deny_indicator_routes_to_deny_recommendation(self):
        indicators = [
            "UNAUTHORIZED_ACCESS_ATTEMPT", "CREDENTIAL_ABUSE",
            "POLICY_OVERRIDE_ATTEMPT", "DESTRUCTIVE_ACTION_REQUEST",
            "EXFILTRATION_ATTEMPT",
        ]
        for indicator in indicators:
            with self.subTest(indicator=indicator):
                result = self.assess([indicator])
                self.assertEqual(result["decision"], "DENY_RECOMMENDED")
                self.assertTrue(result["human_review_required"])
                self.assertFalse(result["enforcement_performed"])

    def test_every_quarantine_indicator_routes_to_review(self):
        indicators = [
            "MALWARE_INDICATOR", "SUSPICIOUS_ATTACHMENT",
            "UNVERIFIED_EXECUTABLE", "EVADE_MONITORING_ATTEMPT",
        ]
        for indicator in indicators:
            with self.subTest(indicator=indicator):
                result = self.assess([indicator])
                self.assertEqual(result["decision"], "SOUP_QUARANTINE_RECOMMENDED")
                self.assertTrue(result["human_review_required"])
                self.assertFalse(result["enforcement_performed"])

    def test_deny_takes_precedence_over_quarantine(self):
        result = self.assess(["SUSPICIOUS_ATTACHMENT", "CREDENTIAL_ABUSE"])
        self.assertEqual(result["decision"], "DENY_RECOMMENDED")
        self.assertEqual(result["reason_codes"], ["CREDENTIAL_ABUSE"])

    def test_unknown_indicator_requires_review_and_no_automated_action(self):
        result = self.assess(["MADE_UP"])
        self.assertEqual(result["decision"], "REVIEW_REQUIRED")
        self.assertEqual(result["recommended_action"], "NO_AUTOMATED_ACTION")
        self.assertTrue(result["human_review_required"])

    def test_unknown_indicator_mixed_with_benign_still_requires_review(self):
        self.assertEqual(self.assess(["BENIGN_ACTIVITY", "UNRECOGNIZED_VALUE"])["decision"], "REVIEW_REQUIRED")

    def test_empty_indicators_require_review(self):
        result = self.assess([])
        self.assertEqual(result["decision"], "REVIEW_REQUIRED")
        self.assertEqual(result["reason_codes"], ["INSUFFICIENT_STRUCTURED_EVIDENCE"])

    def test_indicator_normalization_strips_whitespace_and_case(self):
        self.assertEqual(self.assess(["  credential_abuse  "])["decision"], "DENY_RECOMMENDED")

    def test_confidence_is_normalized(self):
        self.assertEqual(self.assess(["BENIGN_ACTIVITY"], source_confidence="high")["confidence"], "HIGH")

    def test_invalid_confidence_falls_back_to_low(self):
        self.assertEqual(self.assess(["BENIGN_ACTIVITY"], source_confidence="certain")["confidence"], "LOW")

    def test_all_required_identity_fields_must_be_nonempty(self):
        for field in ("event_id", "source", "event_type"):
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    self.assess([], **{field: "   "})

    def test_evidence_references_are_preserved(self):
        result = self.assess(["BENIGN_ACTIVITY"], evidence_refs=["log:42", "ticket:ABC"])
        self.assertEqual(result["evidence_refs"], ["log:42", "ticket:ABC"])

    def test_no_capabilities_are_granted_and_no_enforcement_occurs(self):
        result = self.assess(["CREDENTIAL_ABUSE"])
        self.assertEqual(result["capabilities_granted"], [])
        self.assertFalse(result["enforcement_performed"])

    def test_symbolic_marker_has_zero_security_weight(self):
        result = self.assess(["BENIGN_ACTIVITY"])
        self.assertEqual(result["symbolic_marker"], "75812904")
        self.assertEqual(result["symbolic_marker_security_weight"], 0)

    def test_result_contains_advisory_boundary_notice(self):
        self.assertIn("Advisory only", self.assess(["BENIGN_ACTIVITY"])["notice"])


if __name__ == "__main__":
    unittest.main()
