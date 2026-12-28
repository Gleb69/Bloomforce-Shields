"""Fail-closed Ed25519 identity proof verification. Identity proof is not trust."""
from __future__ import annotations
import base64, hashlib, json
from dataclasses import dataclass

@dataclass(frozen=True)
class IdentityAssertion:
    agent_id: str
    public_key_b64: str
    issued_at: str
    expires_at: str
    signature_b64: str
    protocol_version: str = "1.0"

    def signed_payload(self) -> bytes:
        value={"agent_id":self.agent_id,"expires_at":self.expires_at,
               "issued_at":self.issued_at,"protocol_version":self.protocol_version,
               "public_key_b64":self.public_key_b64}
        return json.dumps(value,sort_keys=True,separators=(",",":")).encode()

def verify_identity(assertion: IdentityAssertion, *, now: str | None=None) -> dict:
    from datetime import datetime, timezone
    try:
        if not isinstance(assertion.agent_id,str) or not assertion.agent_id.strip():
            raise ValueError("agent_id_required")
        if assertion.protocol_version!="1.0": raise ValueError("unsupported_protocol_version")
        issued=datetime.fromisoformat(assertion.issued_at.replace("Z","+00:00"))
        expires=datetime.fromisoformat(assertion.expires_at.replace("Z","+00:00"))
        current=datetime.fromisoformat((now or datetime.now(timezone.utc).isoformat()).replace("Z","+00:00"))
        if any(x.tzinfo is None for x in (issued,expires,current)): raise ValueError("timezone_required")
        if issued>current or expires<=current or expires<=issued: raise ValueError("assertion_outside_validity_window")
        if (expires-issued).total_seconds()>86400: raise ValueError("assertion_lifetime_exceeds_24_hours")
        public_key=base64.b64decode(assertion.public_key_b64,validate=True)
        signature=base64.b64decode(assertion.signature_b64,validate=True)
        if len(public_key)!=32 or len(signature)!=64: raise ValueError("invalid_ed25519_length")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature,assertion.signed_payload())
        return {"verified":True,"status":"VERIFIED_IDENTITY","agent_id":assertion.agent_id,
                "key_fingerprint":hashlib.sha256(public_key).hexdigest(),
                "trust_granted":False,"permissions_granted":[]}
    except Exception as exc:
        return {"verified":False,"status":"UNVERIFIED","reason":type(exc).__name__,
                "trust_granted":False,"permissions_granted":[]}
