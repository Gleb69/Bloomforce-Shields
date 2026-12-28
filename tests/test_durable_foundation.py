import base64
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from bloomforce_mcp.storage.sqlite import SQLiteStore, grant_record_fingerprint
from bloomforce_mcp.identity.registry import IdentityRegistry
from bloomforce_mcp.transport.signing import sign_request, verify_request
from bloomforce_mcp.policy.enforcement import (EnforcementRequest, PersistentEnforcementAdapter,
    sign_capability_grant, grant_signature_verifier)
from bloomforce_mcp.encounter.persistent import PersistentEncounterRegistry
from bloomforce_mcp.encounter.lifecycle import EncounterState
from bloomforce_mcp.messaging.schemas import validate_message

class DurableFoundationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = SQLiteStore(Path(self.tmp.name) / "state.sqlite3")
        self.authority = Ed25519PrivateKey.generate()
        self.agent = Ed25519PrivateKey.generate()
        self.authority_b64 = base64.b64encode(self.authority.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)).decode()
        self.agent_b64 = base64.b64encode(self.agent.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)).decode()

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_database_file_is_created_with_private_permissions(self):
        import os, stat
        if os.name != "posix":
            self.skipTest("POSIX file mode semantics required")
        mode=stat.S_IMODE((Path(self.tmp.name)/"state.sqlite3").stat().st_mode)
        self.assertEqual(mode,0o600)

    def test_database_symlink_path_is_rejected(self):
        import os
        if not hasattr(os,"symlink"):
            self.skipTest("symlinks unavailable")
        link=Path(self.tmp.name)/"linked.sqlite3"
        target=Path(self.tmp.name)/"other.sqlite3"
        target.write_bytes(b"not a database")
        link.symlink_to(target)
        with self.assertRaises(ValueError):
            SQLiteStore(link)
        self.assertEqual(target.read_bytes(),b"not a database")

    def test_audit_survives_restart(self):
        self.store.append_audit("CREATED","enc-1",{"state":"OBSERVED"})
        self.store.append_audit("REVOKED","enc-1",{"reason":"test"})
        self.assertTrue(self.store.verify_audit())
        self.store.close()
        self.store = SQLiteStore(Path(self.tmp.name) / "state.sqlite3")
        self.assertEqual(len(self.store.audit_snapshot()),2)
        self.assertTrue(self.store.verify_audit())

    def test_audit_rows_are_append_only_through_repository_connection(self):
        self.store.append_audit("CREATED","enc-1",{})
        with self.assertRaises(Exception):
            self.store._db.execute("DELETE FROM audit_events")

    def test_enrollment_requires_independent_authority_signature_and_revokes(self):
        registry = IdentityRegistry(self.store,self.authority_b64)
        now = datetime.now(timezone.utc)
        issued,expires = now.isoformat(),(now+timedelta(days=1)).isoformat()
        payload = registry.enrollment_payload("agent-1","key-1",self.agent_b64,issued,expires)
        signature = base64.b64encode(self.authority.sign(payload)).decode()
        enrolled = registry.enroll(agent_id="agent-1",key_id="key-1",public_key_b64=self.agent_b64,
                                   enrolled_at=issued,expires_at=expires,authority_signature_b64=signature)
        self.assertEqual(enrolled["status"],"ENROLLED")
        self.assertTrue(registry.revoke("agent-1","key-1","operator requested"))
        self.assertFalse(registry.revoke("agent-1","key-1","duplicate"))
        self.assertIsNotNone(self.store.get_key("agent-1","key-1")["revoked_at"])

    def test_signed_http_request_replay_is_rejected(self):
        now = int(datetime.now(timezone.utc).timestamp())
        issued = datetime.fromtimestamp(now-10,timezone.utc).isoformat()
        expires = datetime.fromtimestamp(now+3600,timezone.utc).isoformat()
        self.store.enroll_key(agent_id="agent-1",key_id="key-1",public_key_b64=self.agent_b64,
                              enrolled_at=issued,expires_at=expires,enrollment_authority="test-root")
        body = json.dumps({"sender_id":"agent-1"}).encode()
        headers = sign_request(self.agent,agent_id="agent-1",key_id="key-1",method="POST",
                               path="/v1/messages",body=body,nonce="0123456789abcdef",timestamp=str(now))
        self.assertEqual(verify_request(headers,method="POST",path="/v1/messages",body=body,store=self.store,now=now)["authenticated"],"true")
        with self.assertRaises(PermissionError):
            verify_request(headers,method="POST",path="/v1/messages",body=body,store=self.store,now=now)

    def test_enforcement_checks_signed_scope_and_one_time_execution(self):
        now = datetime.now(timezone.utc)
        issued,expires = now.isoformat(),(now+timedelta(minutes=5)).isoformat()
        self.store.enroll_key(agent_id="agent-1",key_id="key-1",public_key_b64=self.agent_b64,
                              enrolled_at=issued,expires_at=expires,enrollment_authority="test-root")
        issuer = Ed25519PrivateKey.generate()
        issuer_public = issuer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        grant = sign_capability_grant({"grant_id":"g-1","agent_id":"agent-1","task_id":"task-1",
                 "capability":"READ_PUBLIC_INFORMATION","resource":"public:docs","issued_at":issued,
                 "expires_at":expires,"policy_version":"1.0","issuer_key_id":"issuer-1"},issuer)
        self.store.save_grant(grant)
        adapter = PersistentEnforcementAdapter(self.store,grant_signature_verifier({"issuer-1":issuer_public}))
        request = EnforcementRequest("agent-1","key-1","g-1","task-1","READ_PUBLIC_INFORMATION","public:docs","request-000000000001")
        called = []
        self.assertEqual(adapter.execute(request,lambda: called.append(True) or "ok"),"ok")
        self.assertEqual(called,[True])
        with self.assertRaises(PermissionError):
            adapter.execute(request,lambda: called.append(True))
        wrong = EnforcementRequest("agent-1","key-1","g-1","task-1","READ_PUBLIC_INFORMATION","private:docs","request-000000000002")
        self.assertFalse(adapter.authorize(wrong)["allowed"])
        self.assertTrue(self.store.revoke_grant("g-1","test revocation"))
        self.assertFalse(adapter.authorize(EnforcementRequest("agent-1","key-1","g-1","task-1",
            "READ_PUBLIC_INFORMATION","public:docs","request-000000000003"))["allowed"])

    def test_enforcement_rejects_grant_mutation_between_verify_and_atomic_claim(self):
        now = datetime.now(timezone.utc)
        issued, expires = now.isoformat(), (now + timedelta(minutes=5)).isoformat()
        self.store.enroll_key(agent_id="agent-1", key_id="key-1", public_key_b64=self.agent_b64,
                              enrolled_at=issued, expires_at=expires, enrollment_authority="test-root")
        issuer = Ed25519PrivateKey.generate()
        issuer_public = issuer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        grant = sign_capability_grant({"grant_id":"g-toctou","agent_id":"agent-1","task_id":"task-1",
            "capability":"READ_PUBLIC_INFORMATION","resource":"public:docs","issued_at":issued,
            "expires_at":expires,"policy_version":"1.0","issuer_key_id":"issuer-1"}, issuer)
        self.store.save_grant(grant)
        adapter = PersistentEnforcementAdapter(self.store, grant_signature_verifier({"issuer-1":issuer_public}))
        request = EnforcementRequest("agent-1","key-1","g-toctou","task-1",
            "READ_PUBLIC_INFORMATION","public:docs","request-toctou-000001")
        original_claim = self.store.claim_enforcement
        def mutate_then_claim(**kwargs):
            self.store._db.execute("UPDATE capability_grants SET resource=? WHERE grant_id=?",
                                   ("private:secrets", "g-toctou"))
            return original_claim(**kwargs)
        self.store.claim_enforcement = mutate_then_claim
        called = []
        with self.assertRaises(PermissionError):
            adapter.execute(request, lambda: called.append(True))
        self.assertEqual(called, [])
        self.assertFalse(self.store._db.execute(
            "SELECT 1 FROM consumed_nonces WHERE nonce=?", ("enforce:"+request.request_id,)
        ).fetchone())

    def test_guarded_enforcement_never_calls_handler_for_denied_preflight(self):
        now = datetime.now(timezone.utc)
        issued, expires = now.isoformat(), (now + timedelta(minutes=5)).isoformat()
        self.store.enroll_key(agent_id="agent-1", key_id="key-1", public_key_b64=self.agent_b64,
                              enrolled_at=issued, expires_at=expires, enrollment_authority="test-root")
        issuer = Ed25519PrivateKey.generate()
        issuer_public = issuer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        grant = sign_capability_grant({"grant_id":"g-guarded","agent_id":"agent-1","task_id":"task-1",
            "capability":"READ_PUBLIC_INFORMATION","resource":"public:docs","issued_at":issued,
            "expires_at":expires,"policy_version":"1.0","issuer_key_id":"issuer-1"}, issuer)
        self.store.save_grant(grant)
        adapter = PersistentEnforcementAdapter(self.store, grant_signature_verifier({"issuer-1":issuer_public}))
        request = EnforcementRequest("agent-1","key-1","g-guarded","task-1",
            "READ_PUBLIC_INFORMATION","public:docs","request-guarded-000001")
        for kwargs in (
            {"policy_integrity_verified":False},
            {"policy_integrity_verified":True,"risk_flags":["POLICY_OVERRIDE_ATTEMPT"]},
        ):
            called = []
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(PermissionError):
                    adapter.execute_guarded(request, lambda: called.append(True), operation="READ",
                                            **kwargs)
                self.assertEqual(called, [])
        result = adapter.execute_guarded(
            request, lambda: "protected-result", operation="READ",
            policy_integrity_verified=True, now=now)
        self.assertEqual(result, "protected-result")

    def test_audit_append_fails_closed_after_chain_tampering(self):
        self.store.append_audit("CREATED","enc-1",{"state":"OBSERVED"})
        self.store._db.execute("DROP TRIGGER audit_no_update")
        self.store._db.execute("UPDATE audit_events SET details_json='{}' WHERE sequence=1")
        self.assertFalse(self.store.verify_audit())
        with self.assertRaisesRegex(RuntimeError,"AUDIT_CHAIN_INVALID"):
            self.store.append_audit("SECOND","enc-1",{})

    def test_legacy_encounter_save_is_create_only_and_audited(self):
        now=datetime.now(timezone.utc)
        item={"encounter_id":"legacy-1","agent_id":"agent-1","state":"OBSERVED",
              "created_at":now.isoformat(),"expires_at":(now+timedelta(hours=1)).isoformat(),
              "revision":1,"evidence_refs":[]}
        self.store.save_encounter(item)
        self.assertEqual(len(self.store.audit_snapshot()),1)
        with self.assertRaises(Exception):
            self.store.save_encounter({**item,"state":"REVOKED","revision":2})
        self.assertEqual(self.store.load_encounter("legacy-1")["state"],"OBSERVED")

    def test_atomic_enforcement_claim_observes_revocation_and_replay(self):
        now=datetime.now(timezone.utc)
        issued,expires=now.isoformat(),(now+timedelta(minutes=5)).isoformat()
        self.store.enroll_key(agent_id="agent-1",key_id="key-1",public_key_b64=self.agent_b64,
                              enrolled_at=issued,expires_at=expires,enrollment_authority="test-root")
        issuer=Ed25519PrivateKey.generate()
        issuer_public=issuer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        grant=sign_capability_grant({"grant_id":"g-atomic","agent_id":"agent-1","task_id":"task-1",
            "capability":"READ_PUBLIC_INFORMATION","resource":"public:docs","issued_at":issued,
            "expires_at":expires,"policy_version":"1.0","issuer_key_id":"issuer-1"},issuer)
        self.store.save_grant(grant)
        self.assertTrue(self.store.claim_enforcement(agent_id="agent-1",key_id="key-1",grant_id="g-atomic",
            task_id="task-1",capability="READ_PUBLIC_INFORMATION",resource="public:docs",request_id="atomic-request-0001",grant_fingerprint=grant_record_fingerprint(grant),
            nonce_expires_at=now.timestamp()+3600,now=now.timestamp()))
        self.assertFalse(self.store.claim_enforcement(agent_id="agent-1",key_id="key-1",grant_id="g-atomic",
            task_id="task-1",capability="READ_PUBLIC_INFORMATION",resource="public:docs",request_id="atomic-request-0001",grant_fingerprint=grant_record_fingerprint(grant),
            nonce_expires_at=now.timestamp()+3600,now=now.timestamp()))
        self.store.revoke_grant("g-atomic","race test")
        self.assertFalse(self.store.claim_enforcement(agent_id="agent-1",key_id="key-1",grant_id="g-atomic",
            task_id="task-1",capability="READ_PUBLIC_INFORMATION",resource="public:docs",request_id="atomic-request-0002",grant_fingerprint=grant_record_fingerprint(grant),
            nonce_expires_at=now.timestamp()+3600,now=now.timestamp()))

    def test_encounter_lifecycle_persists_and_uses_revision_compare_and_swap(self):
        registry = PersistentEncounterRegistry(self.store)
        item = registry.create("agent-persisted")
        updated = registry.transition(item.encounter_id,EncounterState.VERIFIED_IDENTITY,expected_revision=1)
        self.assertEqual(updated.revision,2)
        with self.assertRaises(ValueError):
            registry.transition(item.encounter_id,EncounterState.LIMITED_COOPERATION,expected_revision=1)
        self.store.close()
        self.store = SQLiteStore(Path(self.tmp.name) / "state.sqlite3")
        restored = PersistentEncounterRegistry(self.store).get(item.encounter_id)
        self.assertEqual(restored.state,EncounterState.VERIFIED_IDENTITY)
        self.assertEqual(restored.revision,2)

    def test_published_interoperability_vector_verifies_in_python(self):
        vector_path = Path(__file__).parent / "interop_vectors" / "ed25519_identity_v1.json"
        vector = json.loads(vector_path.read_text())
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(vector["public_key_b64"]))
        key.verify(base64.b64decode(vector["signature_b64"]),vector["signed_payload_utf8"].encode())

    def test_published_message_envelope_vector_matches_python_validator(self):
        vector_path = Path(__file__).parent / "interop_vectors" / "message_envelope_v1.json"
        envelope = json.loads(vector_path.read_text())
        self.assertTrue(validate_message(envelope)["valid"])
        forged = json.loads(vector_path.read_text())
        forged["permissions"]["granted"] = ["ADMIN"]
        self.assertFalse(validate_message(forged)["valid"])

    def test_invalid_enrollment_signature_fails(self):
        registry = IdentityRegistry(self.store,self.authority_b64)
        now = datetime.now(timezone.utc)
        payload = registry.enrollment_payload("agent-1","key-1",self.agent_b64,now.isoformat(),(now+timedelta(hours=1)).isoformat())
        bad = base64.b64encode(self.agent.sign(payload)).decode()
        with self.assertRaises(Exception):
            registry.enroll(agent_id="agent-1",key_id="key-1",public_key_b64=self.agent_b64,
                enrolled_at=now.isoformat(),expires_at=(now+timedelta(hours=1)).isoformat(),authority_signature_b64=bad)

if __name__ == "__main__":
    unittest.main()
