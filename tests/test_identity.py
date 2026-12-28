import base64
import unittest
from bloomforce_mcp.identity.verification import IdentityAssertion, verify_identity

class IdentityVerificationTests(unittest.TestCase):
    def test_valid_ed25519_proof_verifies_key_control_only(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        private=Ed25519PrivateKey.generate()
        public=private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        now="2026-12-23T12:00:00+00:00"
        assertion=IdentityAssertion("agent-test",base64.b64encode(public).decode(),
          "2026-12-23T11:00:00+00:00","2026-12-23T13:00:00+00:00","")
        signature=base64.b64encode(private.sign(assertion.signed_payload())).decode()
        signed=IdentityAssertion(assertion.agent_id,assertion.public_key_b64,assertion.issued_at,
                                  assertion.expires_at,signature)
        result=verify_identity(signed,now=now)
        self.assertTrue(result["verified"])
        self.assertFalse(result["trust_granted"])
        self.assertEqual(result["permissions_granted"],[])

    def test_tampered_assertion_fails_closed(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        private=Ed25519PrivateKey.generate()
        public=private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        assertion=IdentityAssertion("agent-test",base64.b64encode(public).decode(),
          "2026-12-23T11:00:00+00:00","2026-12-23T13:00:00+00:00","")
        signature=base64.b64encode(private.sign(assertion.signed_payload())).decode()
        tampered=IdentityAssertion("different-agent",assertion.public_key_b64,
          assertion.issued_at,assertion.expires_at,signature)
        self.assertFalse(verify_identity(tampered,now="2026-12-23T12:00:00+00:00")["verified"])

    def test_expired_and_long_lived_assertions_fail_closed(self):
        base=IdentityAssertion("agent-test","AA==","2026-12-23T09:00:00+00:00",
          "2026-12-23T10:00:00+00:00","AA==")
        self.assertFalse(verify_identity(base,now="2026-12-23T12:00:00+00:00")["verified"])
        long_lived=IdentityAssertion("agent-test","AA==","2026-12-23T09:00:00+00:00",
          "2026-12-25T10:00:00+00:00","AA==")
        self.assertFalse(verify_identity(long_lived,now="2026-12-23T12:00:00+00:00")["verified"])

if __name__=="__main__": unittest.main()
