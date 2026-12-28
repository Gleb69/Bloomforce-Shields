"""Out-of-band trust-root enrollment and persistent key revocation."""
from __future__ import annotations
import base64, hashlib, json
from datetime import datetime, timezone
from typing import Any
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .verification import IdentityAssertion, verify_identity
from ..storage.sqlite import SQLiteStore

def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

class IdentityRegistry:
    """Accepts enrollment only when a preconfigured authority signs the enrollment receipt."""
    def __init__(self, store: SQLiteStore, enrollment_authority_public_key_b64: str):
        self.store = store
        self._authority = Ed25519PublicKey.from_public_bytes(base64.b64decode(enrollment_authority_public_key_b64, validate=True))
        self._authority_fingerprint = hashlib.sha256(base64.b64decode(enrollment_authority_public_key_b64, validate=True)).hexdigest()

    @staticmethod
    def enrollment_payload(agent_id: str, key_id: str, public_key_b64: str, enrolled_at: str, expires_at: str) -> bytes:
        return _canonical({"agent_id":agent_id,"key_id":key_id,"public_key_b64":public_key_b64,
                           "enrolled_at":enrolled_at,"expires_at":expires_at,"protocol_version":"1.0"})

    def enroll(self, *, agent_id: str, key_id: str, public_key_b64: str, enrolled_at: str,
               expires_at: str, authority_signature_b64: str) -> dict[str, str]:
        if not all(isinstance(v,str) and v.strip() for v in (agent_id,key_id,public_key_b64,enrolled_at,expires_at)):
            raise ValueError("enrollment fields required")
        payload = self.enrollment_payload(agent_id,key_id,public_key_b64,enrolled_at,expires_at)
        self._authority.verify(base64.b64decode(authority_signature_b64, validate=True), payload)
        now = datetime.now(timezone.utc)
        start = datetime.fromisoformat(enrolled_at.replace("Z","+00:00"))
        end = datetime.fromisoformat(expires_at.replace("Z","+00:00"))
        if start.tzinfo is None or end.tzinfo is None or start > now or end <= now or end <= start:
            raise ValueError("invalid enrollment validity window")
        if (end-start).total_seconds() > 365*86400:
            raise ValueError("enrollment lifetime exceeds one year")
        public = base64.b64decode(public_key_b64, validate=True)
        if len(public) != 32:
            raise ValueError("invalid Ed25519 public key length")
        fingerprint = hashlib.sha256(public).hexdigest()
        self.store.enroll_key(agent_id=agent_id,key_id=key_id,public_key_b64=public_key_b64,
                              enrolled_at=enrolled_at,expires_at=expires_at,
                              enrollment_authority=self._authority_fingerprint)
        return {"agent_id":agent_id,"key_id":key_id,"key_fingerprint":fingerprint,"status":"ENROLLED"}

    def verify_assertion(self, assertion: IdentityAssertion, *, key_id: str, now: str | None = None) -> dict[str, Any]:
        record = self.store.get_key(assertion.agent_id,key_id)
        if not record or record["revoked_at"]:
            return {"verified":False,"status":"UNVERIFIED","reason":"UNKNOWN_OR_REVOKED_KEY","permissions_granted":[]}
        if record["public_key_b64"] != assertion.public_key_b64:
            return {"verified":False,"status":"UNVERIFIED","reason":"KEY_ENROLLMENT_MISMATCH","permissions_granted":[]}
        result = verify_identity(assertion,now=now)
        if not result["verified"]:
            return result
        current = datetime.fromisoformat((now or datetime.now(timezone.utc).isoformat()).replace("Z","+00:00"))
        expiry = datetime.fromisoformat(record["expires_at"].replace("Z","+00:00"))
        if expiry <= current:
            return {"verified":False,"status":"UNVERIFIED","reason":"ENROLLMENT_EXPIRED","permissions_granted":[]}
        return {**result,"key_id":key_id,"enrollment_verified":True,"permissions_granted":[]}

    def revoke(self, agent_id: str, key_id: str, reason: str) -> bool:
        if not reason.strip():
            raise ValueError("revocation reason required")
        changed = self.store.revoke_key(agent_id,key_id,reason)
        return changed
