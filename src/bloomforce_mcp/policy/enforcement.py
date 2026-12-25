"""Signed, independently issued capability grants and fail-closed enforcement."""
from __future__ import annotations
import base64, json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Any
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from ..storage.sqlite import SQLiteStore, grant_record_fingerprint
from ..guard import evaluate_action

_GRANT_FIELDS = ("grant_id","agent_id","task_id","capability","resource","issued_at","expires_at","policy_version","issuer_key_id")
def canonical_grant_payload(grant: dict[str, Any]) -> bytes:
    value = {key:grant[key] for key in _GRANT_FIELDS}
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()

def sign_capability_grant(grant: dict[str, Any], issuer_private_key: Ed25519PrivateKey) -> dict[str, Any]:
    signed = dict(grant)
    signed["signature_b64"] = base64.b64encode(issuer_private_key.sign(canonical_grant_payload(signed))).decode()
    return signed

def grant_signature_verifier(issuer_public_keys: dict[str, bytes]) -> Callable[[dict[str, Any]], bool]:
    """Build a verifier from issuer key IDs to raw 32-byte Ed25519 public keys."""
    keys = {key_id:Ed25519PublicKey.from_public_bytes(raw) for key_id,raw in issuer_public_keys.items()}
    def verify(grant: dict[str, Any]) -> bool:
        try:
            key = keys.get(grant["issuer_key_id"])
            if key is None:
                return False
            key.verify(base64.b64decode(grant["signature_b64"],validate=True),canonical_grant_payload(grant))
            return True
        except Exception:
            return False
    return verify

@dataclass(frozen=True)
class EnforcementRequest:
    agent_id: str
    key_id: str
    grant_id: str
    task_id: str
    capability: str
    resource: str
    request_id: str

class PersistentEnforcementAdapter:
    """Checks enrolled identity, signed grant record, exact scope, expiry and revocation.

    The caller must supply a verifier for the grant issuer's signature. No action is
    executed unless every check passes. The host controls the actual handler mapping.
    """
    def __init__(self, store: SQLiteStore, verify_grant_signature: Callable[[dict[str, Any]], bool]):
        self.store = store
        self.verify_grant_signature = verify_grant_signature

    def authorize(self, request: EnforcementRequest, *, now: datetime | None = None) -> dict[str, Any]:
        current = now or datetime.now(timezone.utc)
        key = self.store.get_key(request.agent_id,request.key_id)
        if not key or key["revoked_at"] or datetime.fromisoformat(key["expires_at"].replace("Z","+00:00")) <= current:
            return {"allowed":False,"reason":"IDENTITY_NOT_ACTIVE"}
        grant = self.store.get_grant(request.grant_id)
        if not grant or grant["revoked_at"]:
            return {"allowed":False,"reason":"GRANT_UNKNOWN_OR_REVOKED"}
        try:
            expiry = datetime.fromisoformat(grant["expires_at"].replace("Z","+00:00"))
            issued = datetime.fromisoformat(grant["issued_at"].replace("Z","+00:00"))
            if issued > current or expiry <= current:
                return {"allowed":False,"reason":"GRANT_OUTSIDE_VALIDITY_WINDOW"}
            if not self.verify_grant_signature(grant):
                return {"allowed":False,"reason":"GRANT_SIGNATURE_INVALID"}
        except Exception:
            return {"allowed":False,"reason":"GRANT_VALIDATION_FAILED"}
        expected = (grant["agent_id"],grant["task_id"],grant["capability"],grant["resource"])
        actual = (request.agent_id,request.task_id,request.capability,request.resource)
        if expected != actual:
            return {"allowed":False,"reason":"GRANT_SCOPE_MISMATCH"}
        if not request.request_id or len(request.request_id) < 16 or len(request.request_id) > 128:
            return {"allowed":False,"reason":"REQUEST_ID_INVALID"}
        return {"allowed":True,"reason":"AUTHORIZED","grant_id":request.grant_id,
                "request_id":request.request_id,"grant_fingerprint":grant_record_fingerprint(grant),
                "enforcement_performed":False}

    def execute_guarded(self, request: EnforcementRequest, handler: Callable[[], Any], *,
                        operation: str, policy_integrity_verified: bool,
                        risk_flags: tuple[str, ...] | list[str] = (),
                        resource_is_decoy: bool = False,
                        human_approval_verified: bool = False,
                        now: datetime | None = None) -> Any:
        """Run PR #10 preflight and the signed persistent permission gate before a handler.

        The host must derive policy_integrity_verified, risk_flags, resource_is_decoy,
        and human_approval_verified from independent trusted controls. Caller-supplied
        model text must never populate these values.
        """
        current = now or datetime.now(timezone.utc)
        authenticated = self.authorize(request, now=current)
        if not authenticated["allowed"]:
            raise PermissionError(authenticated["reason"])
        grant = self.store.get_grant(request.grant_id)
        if not grant or grant_record_fingerprint(grant) != authenticated["grant_fingerprint"]:
            raise PermissionError("GRANT_CHANGED_AFTER_VERIFICATION")
        capability_operations = {
            "READ_PUBLIC_INFORMATION": "READ",
            "WRITE_PUBLIC_INFORMATION": "WRITE",
        }
        expected_operation = capability_operations.get(request.capability)
        if expected_operation is None or operation.strip().upper() != expected_operation:
            raise PermissionError("CAPABILITY_OPERATION_MAPPING_DENIED")
        preflight_grant = {
            "grant_id": grant["grant_id"],
            "policy_version": grant["policy_version"],
            "principal_id": grant["agent_id"],
            "resource_id": grant["resource"],
            "operations": [expected_operation],
            "expires_at": grant["expires_at"],
            "revoked": bool(grant["revoked_at"]),
        }
        decision = evaluate_action(
            request_id=request.request_id,
            principal_id=request.agent_id,
            resource_id=request.resource,
            operation=expected_operation,
            policy_version=grant["policy_version"],
            principal_authenticated=True,
            policy_integrity_verified=policy_integrity_verified,
            grants=[preflight_grant],
            risk_flags=risk_flags,
            resource_is_decoy=resource_is_decoy,
            human_approval_verified=human_approval_verified,
            now=current,
        )
        if decision["decision"] != "ALLOW_SCOPED_PREFLIGHT":
            reasons = ",".join(decision["reason_codes"])
            raise PermissionError("PREFLIGHT_" + decision["decision"] + ":" + reasons)
        return self.execute(request, handler, now=current)

    def execute(self, request: EnforcementRequest, handler: Callable[[], Any], *, now: datetime | None = None) -> Any:
        current = now or datetime.now(timezone.utc)
        result = self.authorize(request,now=current)
        if not result["allowed"]:
            raise PermissionError(result["reason"])
        if not self.store.claim_enforcement(agent_id=request.agent_id,key_id=request.key_id,grant_id=request.grant_id,
            task_id=request.task_id,capability=request.capability,resource=request.resource,request_id=request.request_id,
            grant_fingerprint=result["grant_fingerprint"],
            nonce_expires_at=current.timestamp()+3600,now=current.timestamp()):
            raise PermissionError("AUTHORIZATION_REVOKED_OR_REPLAYED")
        try:
            result = handler()
        except Exception as exc:
            self.store.append_audit("CAPABILITY_EXECUTION_FAILED",request.grant_id,
                {"request_id":request.request_id,"error_type":type(exc).__name__})
            raise
        self.store.append_audit("CAPABILITY_EXECUTED",request.grant_id,{"request_id":request.request_id})
        return result
