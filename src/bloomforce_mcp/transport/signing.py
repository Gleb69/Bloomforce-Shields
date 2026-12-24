"""Ed25519 HTTP request authentication with durable nonce replay protection."""
from __future__ import annotations
import base64, hashlib, time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from ..storage.sqlite import SQLiteStore

def request_payload(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> bytes:
    digest = hashlib.sha256(body).hexdigest()
    return chr(10).join((method.upper(),path,timestamp,nonce,digest)).encode()

def sign_request(private_key: Ed25519PrivateKey, *, agent_id: str, key_id: str, method: str,
                 path: str, body: bytes, nonce: str, timestamp: str | None = None) -> dict[str,str]:
    stamp = timestamp or str(int(time.time()))
    signature = private_key.sign(request_payload(method,path,stamp,nonce,body))
    return {"X-Bloomforce-Agent":agent_id,"X-Bloomforce-Key":key_id,
            "X-Bloomforce-Timestamp":stamp,"X-Bloomforce-Nonce":nonce,
            "X-Bloomforce-Signature":base64.b64encode(signature).decode()}

def verify_request(headers: dict[str,str], *, method: str, path: str, body: bytes,
                   store: SQLiteStore, max_skew_seconds: int = 60,
                   now: int | None = None) -> dict[str,str]:
    normalized = {str(k).lower(): str(v) for k,v in headers.items()}
    required = ("x-bloomforce-agent","x-bloomforce-key","x-bloomforce-timestamp","x-bloomforce-nonce","x-bloomforce-signature")
    if any(not normalized.get(k) for k in required):
        raise PermissionError("AUTH_HEADERS_REQUIRED")
    agent,key_id,stamp,nonce,signature = (normalized[k] for k in required)
    try:
        current = int(time.time()) if now is None else now
        issued = int(stamp)
        if abs(current-issued) > max_skew_seconds or len(nonce) < 16 or len(nonce) > 128:
            raise ValueError("REQUEST_OUTSIDE_VALIDITY_WINDOW")
        record = store.get_key(agent,key_id)
        if not record or record["revoked_at"]:
            raise ValueError("UNKNOWN_OR_REVOKED_KEY")
        from datetime import datetime, timezone
        if datetime.fromisoformat(record["expires_at"].replace("Z","+00:00")) <= datetime.fromtimestamp(current,timezone.utc):
            raise ValueError("ENROLLMENT_EXPIRED")
        raw = base64.b64decode(record["public_key_b64"],validate=True)
        Ed25519PublicKey.from_public_bytes(raw).verify(base64.b64decode(signature,validate=True),
            request_payload(method,path,stamp,nonce,body))
        if not store.claim_nonce(agent,nonce,current+max_skew_seconds,now=current):
            raise ValueError("REPLAY_DETECTED")
        return {"agent_id":agent,"key_id":key_id,"authenticated":"true"}
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise PermissionError(str(exc) or "REQUEST_AUTHENTICATION_FAILED") from None
