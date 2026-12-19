import unittest
from bloomforce_mcp.core import assess_event


class AssessEventTests(unittest.TestCase):
    def assess(self, indicators):
        return assess_event(
            event_id="test-001", source="synthetic-test",
            event_type="synthetic_security_event", indicators=indicators,
            evidence_refs=["fixture:test-001"], source_confidence="MODERATE",
        )

    def test_benign(self):
        result = self.assess(["BENIGN_ACTIVITY"])
        self.assertEqual(result["decision"], "BLOOM_ELIGIBLE_FOR_NORMAL_WORKFLOW")
        self.assertFalse(result["enforcement_performed"])

    def test_credential_abuse(self):
        self.assertEqual(self.assess(["CREDENTIAL_ABUSE"])["decision"], "DENY_RECOMMENDED")

    def test_suspicious_attachment(self):
        self.assertEqual(self.assess(["SUSPICIOUS_ATTACHMENT"])["decision"], "SOUP_QUARANTINE_RECOMMENDED")

    def test_unknown_indicator(self):
        result = self.assess(["MADE_UP"])
        self.assertEqual(result["decision"], "REVIEW_REQUIRED")
        self.assertEqual(result["recommended_action"], "NO_AUTOMATED_ACTION")

    def test_symbolic_marker_has_zero_weight(self):
        result = self.assess(["BENIGN_ACTIVITY"])
        self.assertEqual(result["symbolic_marker"], "75812904")
        self.assertEqual(result["symbolic_marker_security_weight"], 0)

    def test_missing_identity_rejected(self):
        with self.assertRaises(ValueError):
            assess_event(event_id="", source="test", event_type="event", indicators=[])


if __name__ == "__main__":
    unittest.main()
