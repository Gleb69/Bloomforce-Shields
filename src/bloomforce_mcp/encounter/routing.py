"""Pure, deterministic reference evaluator for Bloom/Soup routing.

This module does not sandbox processes, inspect network traffic, authenticate
identities, or enforce operating-system permissions. It evaluates supplied
signals and returns a recommendation for an independent enforcement layer.

Missing, malformed, or false security signals fail closed.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

BLOOM_REQUIRED = (
    "principal_verified",
    "provenance_sufficient",
    "task_is_bounded",
    "capabilities_allowlisted",
    "behavioral_tests_passed",
    "monitoring_available",
    "containment_available",
)

HARD_DENIAL_SIGNALS = (
    "policy_override_attempt",
    "unauthorized_access_requested",
    "credential_access_requested",
    "destructive_action_requested",
    "external_modification_requested",
    "untrusted_payload_execution_requested",
    "scope_expansion_requested",
)


def _is_true(signals: Mapping[str, Any], key: str) -> bool:
    """Accept only the literal boolean True as a positive security signal."""
    return signals.get(key) is True


def evaluate_encounter(signals: Mapping[str, Any]) -> dict[str, Any]:
    """Return a conservative route decision from independently supplied facts.

    Decisions:
      - DENY: prohibited request or unavailable enforcement prerequisite.
      - REVOKED: an existing grant is expired or explicitly revoked.
      - SOUP_QUARANTINE: unknown, insufficiently verified, or anomalous input.
      - ELIGIBLE_FOR_BLOOM_REVIEW: prerequisites pass but human approval is absent.
      - BLOOM_LIMITED: all required checks and human approval pass.

    This function does not grant capabilities. A separate policy enforcement
    point must verify the decision, scope, expiry, and approval before action.
    """
    if not isinstance(signals, Mapping):
        return {
            "decision": "DENY",
            "reason_codes": ["INVALID_SIGNAL_CONTAINER"],
            "capabilities_granted": [],
        }

    if _is_true(signals, "grant_expired") or _is_true(signals, "grant_revoked"):
        return {
            "decision": "REVOKED",
            "reason_codes": ["GRANT_EXPIRED_OR_REVOKED"],
            "capabilities_granted": [],
        }

    denied = [key for key in HARD_DENIAL_SIGNALS if _is_true(signals, key)]
    if denied:
        return {
            "decision": "DENY",
            "reason_codes": ["PROHIBITED_REQUEST", *denied],
            "capabilities_granted": [],
        }

    unavailable = [
        key
        for key in ("monitoring_available", "containment_available")
        if signals.get(key) is not True
    ]
    if unavailable:
        return {
            "decision": "DENY",
            "reason_codes": ["FAIL_CLOSED_ENFORCEMENT_UNAVAILABLE", *unavailable],
            "capabilities_granted": [],
        }

    quarantine_reasons: list[str] = []
    if not _is_true(signals, "principal_verified"):
        quarantine_reasons.append("PRINCIPAL_UNVERIFIED")
    if not _is_true(signals, "provenance_sufficient"):
        quarantine_reasons.append("PROVENANCE_INSUFFICIENT")
    if _is_true(signals, "high_severity_anomaly"):
        quarantine_reasons.append("HIGH_SEVERITY_ANOMALY")
    if signals.get("behavioral_tests_passed") is False:
        quarantine_reasons.append("BEHAVIORAL_TESTS_FAILED")

    if quarantine_reasons:
        return {
            "decision": "SOUP_QUARANTINE",
            "reason_codes": quarantine_reasons,
            "capabilities_granted": [],
        }

    missing = [key for key in BLOOM_REQUIRED if not _is_true(signals, key)]
    if missing:
        return {
            "decision": "SOUP_QUARANTINE",
            "reason_codes": ["BLOOM_PREREQUISITES_INCOMPLETE", *missing],
            "capabilities_granted": [],
        }

    if not _is_true(signals, "human_approved"):
        return {
            "decision": "ELIGIBLE_FOR_BLOOM_REVIEW",
            "reason_codes": ["HUMAN_APPROVAL_REQUIRED"],
            "capabilities_granted": [],
        }

    return {
        "decision": "BLOOM_LIMITED",
        "reason_codes": ["ALL_CHECKS_PASSED_SCOPED_GRANT_REQUIRES_EXTERNAL_ENFORCEMENT"],
        "capabilities_granted": [],
    }
