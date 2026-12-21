import unittest

from bloomforce_mcp.evidence import assess_evidence_reference, sha256_bytes


class EvidenceReferenceTests(unittest.TestCase):
    def record(self):
        return {
            "source": {"name": "Example public archive", "url": "https://example.org/item/1"},
            "evidence": {"original_reference": "item-1", "sha256": None},
        }

    def test_reference_defaults_to_unverified(self):
        result = assess_evidence_reference(self.record())
        self.assertEqual(result["evidence_status"], "UNVERIFIED")
        self.assertEqual(result["provenance_status"], "REFERENCE_ONLY")
        self.assertTrue(result["human_review_required"])

    def test_hash_is_recorded_but_not_treated_as_authentication(self):
        record = self.record()
        record["evidence"]["sha256"] = "a" * 64
        result = assess_evidence_reference(record)
        self.assertEqual(result["provenance_status"], "HASH_RECORDED_NOT_AUTHENTICATED")
        self.assertEqual(result["evidence_status"], "UNVERIFIED")
        self.assertFalse(result["automatic_publication"])
        self.assertFalse(result["automatic_enforcement"])

    def test_rejects_non_https_source(self):
        record = self.record()
        record["source"]["url"] = "http://example.org/item/1"
        with self.assertRaises(ValueError):
            assess_evidence_reference(record)

    def test_rejects_invalid_digest(self):
        record = self.record()
        record["evidence"]["sha256"] = "not-a-hash"
        with self.assertRaises(ValueError):
            assess_evidence_reference(record)

    def test_rejects_missing_source_name(self):
        record = self.record()
        record["source"]["name"] = " "
        with self.assertRaises(ValueError):
            assess_evidence_reference(record)

    def test_sha256_is_deterministic(self):
        self.assertEqual(
            sha256_bytes(b"bloomforce"),
            "a5cfd6a3f8c3c7d9a68a2c3b45d6f15d1c2b7b88f3b1a9b5a7a7c3c7a6e7a0f0"
        )


if __name__ == "__main__":
    unittest.main()
