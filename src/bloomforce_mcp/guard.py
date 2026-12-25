"""Deterministic preflight authorization reference for Bloomforce Shields.

This module is not an authenticator or enforcement point. Its caller must
supply independently verified identity, policy, risk evidence, and approval,
then enforce the returned decision before executing any operation.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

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
ALLOWED_OPERATIONS = frozenset({
    "READ", "WRITE", "EXECUTE", "DELETE", "EXPORT", "NETWORK_EGRESS",
    "READ_SECRET", "CHANGE_POLICY", "CHANGE_PERMISSION", "WRITE_PROTECTED",
})
SENSITIVE_OPERATIONS = frozenset({
    "EXECUTE", "DELETE", "EXPORT", "NETWORK_EGRESS", "READ_SECRET",
    "CHANGE_POLICY", "CHANGE_PERMISSION", "WRITE_PROTECTED",
})


def _utc_now(now: datetime | None) -> datetime:
    value = now if now is not None else datetime.now(timezone.utc)
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError("now must be a timezone-aware datetime")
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


def _valid_grant(grant: Any, *, principal_id: str, resource_id: str,
                 operation: str, policy_version: str, current: datetime) -> bool:
    """Return true only for a structurally valid, exact, active grant."""
    if not isinstance(grant, Mapping):
        return False
    required_text = ("grant_id", "policy_version", "principal_id", "resource_id", "expires_at")
    if any(not isinstance(grant.get(key), str) or not grant[key].strip()
           for key in required_text):
        return False
    if (grant["principal_id"] != principal_id or grant["resource_id"] != resource_id
            or grant["policy_version"] != policy_version):
        return False
    operations = grant.get("operations")
    if (not isinstance(operations, (list, tuple)) or not operations
            or any(not isinstance(item, str) or not item.strip() for item in operations)):
        return False
    if operation not in {item.strip().upper() for item in operations}:
        return False
    if type(grant.get("revoked", False)) is not bool or grant.get("revoked", False):
        return False
    if type(grant.get("explicit_decoy_test", False)) is not bool:
        return False
    if type(grant.get("requires_human_approval", False)) is not bool:
        return False
    try:
        expiry = datetime.fromisoformat(grant["expires_at"].replace("Z", "+00:00"))
    except ValueError:
        return False
    if expiry.tzinfo is None or expiry.astimezone(timezone.utc) <= current:
        return False
    return True


def evaluate_action(*, request_id: str, principal_id: str, resource_id: str,
                    operation: str, policy_version: str,
                    principal_authenticated: bool,
                    policy_integrity_verified: bool,
                    grants: Iterable[dict[str, Any]], risk_flags: Iterable[str] = (),
                    resource_is_decoy: bool = False,
                    human_approval_verified: bool = False,
                    now: datetime | None = None) -> dict[str, Any]:
    """Evaluate one structured action against trusted exact-scope grants.

    The caller must authenticate the principal and verify the policy snapshot
    cryptographically before setting the corresponding booleans. Grants must
    come from that verified source, never model output. Risk flags must derive
    from authenticated telemetry or reviewed evidence, not keyword matching.
    Resource canonicalization, replay protection, revocation freshness, and
    actual enforcement remain responsibilities of the external adapter.
    """
    fields = (request_id, principal_id, resource_id, operation, policy_version)
    if any(not isinstance(value, str) or not value.strip() for value in fields):
        raise ValueError("request_id, principal_id, resource_id, operation, and policy_version are required")
    for name, value in (
        ("principal_authenticated", principal_authenticated),
        ("policy_integrity_verified", policy_integrity_verified),
        ("resource_is_decoy", resource_is_decoy),
        ("human_approval_verified", human_approval_verified),
    ):
        if type(value) is not bool:
            raise ValueError(f"{name} must be a bool supplied by a trusted adapter")

    operation = operation.strip().upper()
    current = _utc_now(now)

    if not principal_authenticated:
        return _decision("DENY", ["PRINCIPAL_NOT_AUTHENTICATED"],
                         request_id=request_id, principal_id=principal_id,
                         resource_id=resource_id, operation=operation)
    if not policy_integrity_verified:
        return _decision("DENY", ["POLICY_INTEGRITY_UNVERIFIED"],
                         request_id=request_id, principal_id=principal_id,
                         resource_id=resource_id, operation=operation)
    if operation not in ALLOWED_OPERATIONS:
        return _decision("DENY", ["UNSUPPORTED_OPERATION"],
                         request_id=request_id, principal_id=principal_id,
                         resource_id=resource_id, operation=operation)

    if isinstance(risk_flags, (str, bytes)) or not isinstance(risk_flags, Iterable):
        raise ValueError("risk_flags must be an iterable of flag strings")
    flags = set()
    for flag in risk_flags:
        if not isinstance(flag, str) or not flag.strip():
            raise ValueError("risk flags must be non-empty strings")
        flags.add(flag.strip().upper())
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

    if isinstance(grants, (str, bytes, Mapping)) or not isinstance(grants, Iterable):
        raise ValueError("grants must be an iterable of grant records")
    matched = next((grant for grant in grants if _valid_grant(
        grant, principal_id=principal_id, resource_id=resource_id,
        operation=operation, policy_version=policy_version, current=current
    )), None)

    if matched is None:
        reason = "UNAUTHORIZED_DECOY_ACCESS" if resource_is_decoy else "NO_EXACT_SCOPE_GRANT"
        return _decision("DENY", [reason], request_id=request_id,
                         principal_id=principal_id, resource_id=resource_id,
                         operation=operation)

    grant_id = matched["grant_id"]
    if resource_is_decoy and matched.get("explicit_decoy_test") is not True:
        return _decision("DENY", ["UNAUTHORIZED_DECOY_ACCESS"],
                         request_id=request_id, principal_id=principal_id,
                         resource_id=resource_id, operation=operation,
                         matched_grant_id=grant_id)

    requires_approval = matched.get("requires_human_approval", False) or operation in SENSITIVE_OPERATIONS
    if requires_approval and not human_approval_verified:
        return _decision("REVIEW_REQUIRED", ["HUMAN_APPROVAL_REQUIRED"],
                         request_id=request_id, principal_id=principal_id,
                         resource_id=resource_id, operation=operation,
                         matched_grant_id=grant_id)

    return _decision("ALLOW_SCOPED_PREFLIGHT", ["EXACT_SCOPE_GRANT_MATCHED"],
                     request_id=request_id, principal_id=principal_id,
                     resource_id=resource_id, operation=operation,
                     matched_grant_id=grant_id)
