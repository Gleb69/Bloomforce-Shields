"""Consistency checks for reference-only Bloom/Soup artifacts."""
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_json(relative_path):
    with (ROOT / relative_path).open("r", encoding="utf-8") as stream:
        return json.load(stream)


class ReferenceArtifactTests(unittest.TestCase):
    def test_policy_is_reference_only_and_fail_closed(self):
        policy = load_json("policies/bloom-soup-policy.reference.json")
        self.assertEqual(policy["status"], "reference_only_not_enforced")
        self.assertEqual(policy["default_decision"], "DENY")
        self.assertFalse(policy["soup"]["execute_untrusted_payloads"])
        self.assertFalse(policy["soup"]["modify_external_systems"])
        self.assertFalse(policy["symbolic_markers"]["authentication_use"])
        self.assertFalse(policy["symbolic_markers"]["authorization_use"])
        self.assertFalse(policy["symbolic_markers"]["cryptographic_use"])

    def test_event_schema_is_closed_and_declares_decisions(self):
        schema = load_json("schemas/encounter-event.schema.json")
        self.assertEqual(schema["type"], "object")
        self.assertIs(schema["additionalProperties"], False)
        self.assertTrue(set(schema["required"]).issubset(schema["properties"]))
        decisions = set(schema["properties"]["decision"]["enum"])
        self.assertTrue({"DENY", "SOUP_QUARANTINE", "ELIGIBLE_FOR_BLOOM_REVIEW",
                         "BLOOM_LIMITED", "REVOKED", "CLOSED"}.issubset(decisions))

    def test_synthetic_scenarios_use_schema_decisions(self):
        scenarios = load_json("tests/encounter-routing-cases.json")
        schema = load_json("schemas/encounter-event.schema.json")
        self.assertEqual(scenarios["status"], "synthetic_expected_results_not_executable_tests")
        ids = [case["id"] for case in scenarios["cases"]]
        self.assertEqual(len(ids), len(set(ids)))
        decisions = set(schema["properties"]["decision"]["enum"])
        self.assertTrue(all(case["expected_decision"] in decisions for case in scenarios["cases"]))


if __name__ == "__main__":
    unittest.main()
