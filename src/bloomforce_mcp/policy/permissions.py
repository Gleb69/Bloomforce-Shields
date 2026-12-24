"""Task-scoped capability grants. This module does not enforce external actions."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import RLock
from uuid import uuid4

@dataclass(frozen=True)
class CapabilityGrant:
    grant_id: str; agent_id: str; task_id: str; capability: str; resource: str
    issued_at: datetime; expires_at: datetime; policy_version: str

class CapabilityAuthority:
    def __init__(self, allowed_capabilities: set[str] | None = None):
        self.allowed=allowed_capabilities or {"READ_PUBLIC_INFORMATION","SUBMIT_SANITIZED_EVENT"}
        self._grants={}; self._revoked=set(); self._lock=RLock()

    def issue(self, *, agent_id: str, task_id: str, capability: str, resource: str,
              ttl_seconds: int=300, policy_version: str="1.0",
              state: str="LIMITED_COOPERATION", human_approved: bool=False) -> CapabilityGrant:
        if state not in {"LIMITED_COOPERATION","BLOOM_ELIGIBLE"}: raise PermissionError("encounter state not eligible")
        if capability not in self.allowed: raise PermissionError("capability not allowlisted")
        if not all(x.strip() for x in (agent_id,task_id,resource)): raise ValueError("scope fields required")
        if not 1 <= ttl_seconds <= 3600: raise ValueError("grant TTL must be 1..3600 seconds")
        if capability not in {"READ_PUBLIC_INFORMATION","SUBMIT_SANITIZED_EVENT"} and not human_approved:
            raise PermissionError("human approval required")
        now=datetime.now(timezone.utc)
        grant=CapabilityGrant(str(uuid4()),agent_id,task_id,capability,resource,now,now+timedelta(seconds=ttl_seconds),policy_version)
        with self._lock: self._grants[grant.grant_id]=grant
        return grant

    def authorize(self, grant_id: str, *, agent_id: str, task_id: str, capability: str,
                  resource: str, now: datetime | None=None) -> bool:
        current=now or datetime.now(timezone.utc)
        with self._lock: grant=self._grants.get(grant_id); revoked=grant_id in self._revoked
        return bool(grant and not revoked and grant.expires_at>current and
          (grant.agent_id,grant.task_id,grant.capability,grant.resource)==(agent_id,task_id,capability,resource))

    def revoke(self, grant_id: str) -> bool:
        with self._lock:
            if grant_id not in self._grants: return False
            self._revoked.add(grant_id); return True
