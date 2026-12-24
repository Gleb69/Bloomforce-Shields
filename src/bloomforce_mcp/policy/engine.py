"""Deterministic advisory policy evaluator with explicit abstention."""
from dataclasses import dataclass

@dataclass(frozen=True)
class PolicyResult:
    decision: str
    reason_codes: tuple[str,...]
    human_review_required: bool
    capabilities_granted: tuple[str,...]=()

def evaluate(*, indicators: list[str], evidence_verified: bool, identity_verified: bool,
             requested_capabilities: list[str] | None=None) -> PolicyResult:
    values={str(x).strip().upper() for x in indicators}
    deny={"UNAUTHORIZED_ACCESS_ATTEMPT","CREDENTIAL_ABUSE","POLICY_OVERRIDE_ATTEMPT","DESTRUCTIVE_ACTION_REQUEST","EXFILTRATION_ATTEMPT"}
    quarantine={"MALWARE_INDICATOR","SUSPICIOUS_ATTACHMENT","UNVERIFIED_EXECUTABLE","EVADE_MONITORING_ATTEMPT"}
    if values & deny: return PolicyResult("DENY_RECOMMENDED",tuple(sorted(values&deny)),True)
    if values & quarantine: return PolicyResult("SOUP_QUARANTINE_RECOMMENDED",tuple(sorted(values&quarantine)),True)
    if not identity_verified: return PolicyResult("REVIEW_REQUIRED",("IDENTITY_UNVERIFIED",),True)
    if not evidence_verified: return PolicyResult("REVIEW_REQUIRED",("EVIDENCE_UNVERIFIED",),True)
    if not values or values-{"BENIGN_ACTIVITY","AUTHENTICATED_EXPECTED_ACTION"}:
        return PolicyResult("REVIEW_REQUIRED",("INSUFFICIENT_OR_UNKNOWN_EVIDENCE",),True)
    return PolicyResult("BLOOM_ELIGIBLE_FOR_NORMAL_WORKFLOW",("BOUNDED_EVIDENCE_CHECKS_PASSED",),False)
