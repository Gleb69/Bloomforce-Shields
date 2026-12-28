"""Revision-checked, expiring, process-local encounter registry."""
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from threading import RLock
from uuid import uuid4

class EncounterState(str, Enum):
    UNKNOWN="UNKNOWN"; OBSERVED="OBSERVED"; VERIFIED_IDENTITY="VERIFIED_IDENTITY"
    LIMITED_COOPERATION="LIMITED_COOPERATION"; BLOOM_ELIGIBLE="BLOOM_ELIGIBLE"
    RESTRICTED="RESTRICTED"; QUARANTINED="QUARANTINED"; REVOKED="REVOKED"

@dataclass
class Encounter:
    encounter_id: str
    agent_id: str
    state: EncounterState
    created_at: datetime
    expires_at: datetime
    evidence_refs: list[str] = field(default_factory=list)
    revision: int = 1

class EncounterRegistry:
    def __init__(self, ttl_seconds: int = 3600):
        if ttl_seconds < 1: raise ValueError("ttl_seconds must be positive")
        self.ttl=ttl_seconds; self._items={}; self._lock=RLock()

    def create(self, agent_id: str, *, now: datetime | None = None) -> Encounter:
        if not agent_id.strip(): raise ValueError("agent_id required")
        current=now or datetime.now(timezone.utc)
        item=Encounter(str(uuid4()),agent_id,EncounterState.OBSERVED,current,current+timedelta(seconds=self.ttl))
        with self._lock: self._items[item.encounter_id]=item
        return item

    def transition(self, encounter_id: str, target: EncounterState, *, expected_revision: int,
                   evidence_ref: str | None = None, now: datetime | None = None) -> Encounter:
        allowed={
          EncounterState.OBSERVED:{EncounterState.VERIFIED_IDENTITY,EncounterState.RESTRICTED,EncounterState.QUARANTINED,EncounterState.REVOKED},
          EncounterState.VERIFIED_IDENTITY:{EncounterState.LIMITED_COOPERATION,EncounterState.RESTRICTED,EncounterState.QUARANTINED,EncounterState.REVOKED},
          EncounterState.LIMITED_COOPERATION:{EncounterState.BLOOM_ELIGIBLE,EncounterState.RESTRICTED,EncounterState.QUARANTINED,EncounterState.REVOKED},
          EncounterState.BLOOM_ELIGIBLE:{EncounterState.LIMITED_COOPERATION,EncounterState.RESTRICTED,EncounterState.QUARANTINED,EncounterState.REVOKED},
          EncounterState.RESTRICTED:{EncounterState.OBSERVED,EncounterState.QUARANTINED,EncounterState.REVOKED},
          EncounterState.QUARANTINED:{EncounterState.OBSERVED,EncounterState.REVOKED}}
        with self._lock:
            item=self._items.get(encounter_id)
            if item is None: raise KeyError("unknown encounter")
            if item.expires_at <= (now or datetime.now(timezone.utc)): raise ValueError("encounter expired")
            if item.revision != expected_revision: raise ValueError("stale encounter revision")
            if target not in allowed.get(item.state,set()): raise ValueError("invalid state transition")
            item.state=target; item.revision+=1
            if evidence_ref: item.evidence_refs.append(evidence_ref)
            return item

    def get(self, encounter_id: str) -> Encounter | None:
        with self._lock:
            item=self._items.get(encounter_id)
            return None if item and item.expires_at <= datetime.now(timezone.utc) else item
