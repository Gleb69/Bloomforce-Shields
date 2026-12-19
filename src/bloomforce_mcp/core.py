"""Deterministic advisory routing. No host inspection or enforcement."""

from typing import Any

SYMBOLIC_MARKER = "75812904"
DENY = {
    "UNAUTHORIZED_ACCESS_ATTEMPT",
    "CREDENTIAL_ABUSE",
    "POLICY_OVERRIDE_ATTEMPT",
    "DESTRUCTIVE_ACTION_REQUEST",
    "EXFILTRATION_ATTEMPT",
}
QUARANTINE = {
    "MALWARE_INDICATOR",
    "SUSPICIOUS_ATTACHMENT",
    "UNVERIFIED_EXECUTABLE",
    "EVADE_MONITORING_ATTEMPT",
}
KNOWN = DENY | QUARANTINE | {"BENIGN_ACTIVITY", "AUTHENTICATED_EXPECTED_ACTION"}
CONFIDENCE = {"LOW", "MODERATE", "HIGH", "CONFIRMED"}


def assess_event(*, event_id: str, source: str, event_type: str,
                 indicators: list[str] | None = None,
                 evidence_refs: list[str] | None = None,
                 source_confidence: str = "LOW") -> dict[str, Any]:
    """Classify caller-supplied structured indicators; return advice only."""
    if not event_id.strip() or not source.strip() or not event_type.strip():
        raise ValueError("event_id, source, and event_type must be non-empty")
    values = {str(x).strip().upper() for x in (indicators or []) if str(x).strip()}
    confidence = source_confidence.upper()
    if confidence not in CONFIDENCE:
        confidence = "LOW"

    deny_hits = sorted(values & DENY)
    quarantine_hits = sorted(values & QUARANTINE)
    unknown = values - KNOWN
    if deny_hits:
        decision, action, reasons, review = (
            "DENY_RECOMMENDED", "BLOCK_REQUEST_AND_ROUTE_TO_OWNER_REVIEW",
            deny_hits, True)
    elif quarantine_hits:
        decision, action, reasons, review = (
            "SOUP_QUARANTINE_RECOMMENDED", "HOLD_RELEVANT_ARTIFACT_FOR_ANALYST_REVIEW",
            quarantine_hits, True)
    elif unknown:
        decision, action, reasons, review = (
            "REVIEW_REQUIRED", "NO_AUTOMATED_ACTION",
            ["UNKNOWN_INDICATOR_VALUE"], True)
    elif values and values <= {"BENIGN_ACTIVITY", "AUTHENTICATED_EXPECTED_ACTION"}:
        decision, action, reasons, review = (
            "BLOOM_ELIGIBLE_FOR_NORMAL_WORKFLOW", "CONTINUE_EXISTING_CONTROLS",
            ["NO_CONFIGURED_RISK_INDICATOR"], False)
    else:
        decision, action, reasons, review = (
            "REVIEW_REQUIRED", "NO_AUTOMATED_ACTION",
            ["INSUFFICIENT_STRUCTURED_EVIDENCE"], True)

    return {
        "schema_version": "1.0", "event_id": event_id, "source": source,
        "event_type": event_type, "decision": decision, "confidence": confidence,
        "reason_codes": reasons, "evidence_refs": list(evidence_refs or []),
        "recommended_action": action, "human_review_required": review,
        "capabilities_granted": [], "enforcement_performed": False,
        "symbolic_marker": SYMBOLIC_MARKER, "symbolic_marker_security_weight": 0,
        "notice": "Advisory only. Validate provenance and use an independently authorized enforcement system."
    }
