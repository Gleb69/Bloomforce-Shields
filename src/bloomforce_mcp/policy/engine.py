"""Configurable deterministic policy engine with explicit abstention."""
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Mapping

DEFAULT_RULES = {
    "policy_version": "1.0",
    "deny": ["UNAUTHORIZED_ACCESS_ATTEMPT","CREDENTIAL_ABUSE","POLICY_OVERRIDE_ATTEMPT",
             "DESTRUCTIVE_ACTION_REQUEST","EXFILTRATION_ATTEMPT"],
    "quarantine": ["MALWARE_INDICATOR","SUSPICIOUS_ATTACHMENT","UNVERIFIED_EXECUTABLE","EVADE_MONITORING_ATTEMPT"],
    "benign": ["BENIGN_ACTIVITY","AUTHENTICATED_EXPECTED_ACTION"]
}

@dataclass(frozen=True)
class PolicyResult:
    decision: str
    reason_codes: tuple[str,...]
    human_review_required: bool
    capabilities_granted: tuple[str,...]=()
    policy_version: str="1.0"

class PolicyEngine:
    """Rules are explicit configuration; evaluation never issues permissions."""
    def __init__(self, rules: Mapping | None=None):
        config=dict(rules or DEFAULT_RULES)
        if set(config)!={"policy_version","deny","quarantine","benign"}:
            raise ValueError("policy fields do not match supported schema")
        if not isinstance(config["policy_version"],str) or not config["policy_version"].strip():
            raise ValueError("policy_version required")
        for key in ("deny","quarantine","benign"):
            if not isinstance(config[key],list) or not all(isinstance(x,str) and x.strip() for x in config[key]):
                raise ValueError(f"{key} must be a list of non-empty strings")
            config[key]=[x.strip().upper() for x in config[key]]
        groups=[set(config[k]) for k in ("deny","quarantine","benign")]
        if any(groups[i]&groups[j] for i in range(3) for j in range(i+1,3)):
            raise ValueError("policy indicator groups must not overlap")
        self.version=config["policy_version"]
        self.deny,self.quarantine,self.benign=groups

    @classmethod
    def from_file(cls, path: str | Path) -> "PolicyEngine":
        with Path(path).open("r",encoding="utf-8") as stream:
            value=json.load(stream)
        if not isinstance(value,dict): raise ValueError("policy file must contain a JSON object")
        return cls(value)

    def evaluate(self, *, indicators: list[str], evidence_verified: bool,
                 identity_verified: bool, requested_capabilities: list[str] | None=None) -> PolicyResult:
        values={str(x).strip().upper() for x in indicators}
        deny_hits=values&self.deny
        quarantine_hits=values&self.quarantine
        if deny_hits: return PolicyResult("DENY_RECOMMENDED",tuple(sorted(deny_hits)),True,policy_version=self.version)
        if quarantine_hits: return PolicyResult("SOUP_QUARANTINE_RECOMMENDED",tuple(sorted(quarantine_hits)),True,policy_version=self.version)
        if not identity_verified: return PolicyResult("REVIEW_REQUIRED",("IDENTITY_UNVERIFIED",),True,policy_version=self.version)
        if not evidence_verified: return PolicyResult("REVIEW_REQUIRED",("EVIDENCE_UNVERIFIED",),True,policy_version=self.version)
        if not values or values-self.benign:
            return PolicyResult("REVIEW_REQUIRED",("INSUFFICIENT_OR_UNKNOWN_EVIDENCE",),True,policy_version=self.version)
        return PolicyResult("BLOOM_ELIGIBLE_FOR_NORMAL_WORKFLOW",("BOUNDED_EVIDENCE_CHECKS_PASSED",),False,policy_version=self.version)

_default_engine=PolicyEngine()

def evaluate(*, indicators: list[str], evidence_verified: bool, identity_verified: bool,
             requested_capabilities: list[str] | None=None) -> PolicyResult:
    """Backward-compatible default policy entry point."""
    return _default_engine.evaluate(indicators=indicators,evidence_verified=evidence_verified,
                                    identity_verified=identity_verified,
                                    requested_capabilities=requested_capabilities)
