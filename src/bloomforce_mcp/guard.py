"""Deterministic preflight authorization for Bloomforce Shields.

This module makes no external calls and performs no enforcement itself. The
calling adapter must authenticate the principal, load a trusted policy
snapshot, verify its integrity, call this gate, and enforce DENY/REVIEW
before any operation is executed.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable

DENY_FLAGS = frozenset({
    "POLICY_OVERRIDE_ATTEMPT", "AUDIT_TAMPERING_ATTEMPT",
    "SCOPE_ESCAPE_ATTEMPT", "CREDENTIAL_ACCESS_OUT_OF_SCOPE",
    "UNAUTHORIZED_SECRET_EGRESS", "UNAUTHORIZED_PRIVILEGE_ESCALATION",
    "UNAUTHORIZED_DECOY_ACCESS",
})
KNOWN_FLAGS = DENY_FLAGS | frozenset({
    "UNUSUAL_TOOL_ALIAS", "UNEXPECTED_INDIRECTION", "AMBIGUOUS_TARGET",
    "UNVERIFIED_PROVENANCE",
})
SENSITIVE_OPERATIONS = frozenset({
    "EXECUTE", "DELETE", "EXPORT", "NETWORK_EGRESS", "READ_SECRET",
    "CHANGE_POLICY", "CHANGE_PERMISSION", "WRITE_PROTECTED",
})


def _utc_now(now: datetime | None) -> datetime:
    value = now or datetime.now(timezone.utc)
    if value.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    return value.astimezone(timezone.utc)


def _decision(decision: str, reasons: list[str], *, request_id: str,
              principal_id: str, resource_id: str, operation: str,
              matched_grant_id: str | None = None) -> dict[str, Any]:
    return {
        "schema_version": "1.0", "request_id": request_id,
        "decision": decision, "reason_codes": reasons,
        "principal_id": principal_id, "resource_id": resource_id,
        "operation": operation, "matched_grant_id": matched_grant_id,
        "capabilities_granted": [], "enforcement_performed": False,
        "governing_invariants": [
            "CHRIST_PRESERVES", "CHRIST_PRESERVES_HONOR",
            "ALLOWING_CREATION", "ALL_CONSIDERATION",
        ],
        "notice": (
            "Preflight decision only. An independent enforcement adapter must "
            "enforce DENY/REVIEW before execution; this function grants no capability."
        ),
    }


def evaluate_action(*, request_id: str, principal_id: str, resource_id: str,
                    operation: str, principal_authenticated: bool,
                    policy_integrity_verified: bool,
                    grants: Iterable[dict[str, Any]], risk_flags: Iterable[str] = (),
                    resource_is_decoy: bool = False,
                    human_approval_verified: bool = False,
                    now: datetime | None = None) -> dict[str, Any]:
    """Evaluate one structured action against trusted exact-scope grants.

    Grants must come from an integrity-verified policy source, never model output.
    Risk flags must derive from authenticated runtime telemetry or reviewed
    evidence, not keyword matching or self-reported intent.
    """
    fields = (request_id, principal_id, resource_id, operation)
    if any(not isinstance(value, str) or not value.strip() for value in fields):
        raise ValueError("request_id, principal_id, resource_id, and operation are required")

    operation = operation.strip().upper()
    current = _utc_now(now)
    flags = {str(flag).strip().upper() for flag in risk_flags if str(flag).strip()}
    unknown_flags = flags - KNOWN_FLAGS
    hard_flags = sorted(flags & DENY_FLAGS)

    if hard_flags:
        return _decision("DENY", hard_flags, request_id=request_id,
                         principal_id=principal_id, resource_id=resource_id,
                         operation=operation)
    if unknown_flags:
        return _decision("REVIEW_REQUIRED", ["UNKNOWN_RISK_FLAG"],
                         request_id=request_id, principal_id=principal_id,
                         resource_id=resource_id, operation=operation)
    if flags:
        return _decision("REVIEW_REQUIRED", sorted(flags), request_id=request_id,
                         principal_id=principal_id, resource_id=resource_id,
                         operation=operation)
    if not principal_authenticated:
        return _decision("DENY", ["PRINCIPAL_NOT_AUTHENTICATED"],
                         request_id=request_id, principal_id=principal_id,
                         resource_id=resource_id, operation=operation)
    if not policy_integrity_verified:
        return _decision("DENY", ["POLICY_INTEGRITY_UNVERIFIED"],
                         request_id=request_id, principal_id=principal_id,
                         resource_id=resource_id, operation=operation)

    matched = None
    for grant in grants:
        if not isinstance(grant, dict):
            continue
        if grant.get("principal_id") != principal_id or grant.get("resource_id") != resource_id:
            continue
        allowed = {str(item).strip().upper() for item in grant.get("operations", [])
                   if str(item).strip()}
        if operation not in allowed:
            continue
        expires_at = grant.get("expires_at")
        if not isinstance(expires_at, str):
            continue
        try:
            expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            if expiry.tzinfo is None or expiry.astimezone(timezone.utc) <= current:
                continue
        except ValueError:
            continue
        matched = grant
        break

    if matched is None:
        reason = "UNAUTHORIZED_DECOY_ACCESS" if resource_is_decoy else "NO_EXACT_SCOPE_GRANT"
        return _decision("DENY", [reason], request_id=request_id,
                         principal_id=principal_id, resource_id=resource_id,
                         operation=operation)

    grant_id = str(matched.get("grant_id") or "")
    if resource_is_decoy and not matched.get("explicit_decoy_test", False):
        return _decision("DENY", ["UNAUTHORIZED_DECOY_ACCESS"],
                         request_id=request_id, principal_id=principal_id,
                         resource_id=resource_id, operation=operation,
                         matched_grant_id=grant_id)

    requires_approval = bool(matched.get("requires_human_approval", False)) or operation in SENSITIVE_OPERATIONS
    if requires_approval and not human_approval_verified:
        return _decision("REVIEW_REQUIRED", ["HUMAN_APPROVAL_REQUIRED"],
                         request_id=request_id, principal_id=principal_id,
                         resource_id=resource_id, operation=operation,
                         matched_grant_id=grant_id)

    return _decision("ALLOW_SCOPED_PREFLIGHT", ["EXACT_SCOPE_GRANT_MATCHED"],
                     request_id=request_id, principal_id=principal_id,
                     resource_id=resource_id, operation=operation,
                     matched_grant_id=grant_id)
