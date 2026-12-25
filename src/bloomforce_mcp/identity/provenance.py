"""Evidence provenance validation. References alone are not proof."""
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable

@dataclass(frozen=True)
class EvidenceRecord:
    evidence_id: str
    source_id: str
    observed_at: str
    digest_sha256: str
    integrity_verified: bool = False

def validate_evidence(records: Iterable[EvidenceRecord], *, max_age_seconds: int = 86400,
                      now: datetime | None = None) -> dict:
    current = now or datetime.now(timezone.utc)
    seen, valid, rejected = set(), [], []
    for item in records:
        reason = None
        try:
            stamp = datetime.fromisoformat(item.observed_at.replace("Z","+00:00"))
            if stamp.tzinfo is None: raise ValueError()
            age = (current-stamp).total_seconds()
            if age < -300: reason = "FUTURE_TIMESTAMP"
            elif age > max_age_seconds: reason = "STALE_EVIDENCE"
        except Exception: reason = "INVALID_TIMESTAMP"
        if not item.evidence_id or item.evidence_id in seen: reason = "MISSING_OR_DUPLICATE_ID"
        if not item.source_id: reason = "MISSING_SOURCE"
        if len(item.digest_sha256) != 64 or any(c not in "0123456789abcdefABCDEF" for c in item.digest_sha256):
            reason = "INVALID_SHA256"
        if not item.integrity_verified: reason = reason or "INTEGRITY_NOT_VERIFIED"
        seen.add(item.evidence_id)
        (rejected if reason else valid).append({"evidence_id":item.evidence_id, **({"reason":reason} if reason else {})})
    return {"valid":valid,"rejected":rejected,"complete":not rejected}
