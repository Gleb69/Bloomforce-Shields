"""Durable, revision-checked encounter lifecycle backed by SQLite."""
from __future__ import annotations
from datetime import datetime, timedelta, timezone
from uuid import uuid4
from ..storage.sqlite import SQLiteStore
from .lifecycle import Encounter, EncounterState

_ALLOWED = {
    EncounterState.OBSERVED:{EncounterState.VERIFIED_IDENTITY,EncounterState.RESTRICTED,EncounterState.QUARANTINED,EncounterState.REVOKED},
    EncounterState.VERIFIED_IDENTITY:{EncounterState.LIMITED_COOPERATION,EncounterState.RESTRICTED,EncounterState.QUARANTINED,EncounterState.REVOKED},
    EncounterState.LIMITED_COOPERATION:{EncounterState.BLOOM_ELIGIBLE,EncounterState.RESTRICTED,EncounterState.QUARANTINED,EncounterState.REVOKED},
    EncounterState.BLOOM_ELIGIBLE:{EncounterState.LIMITED_COOPERATION,EncounterState.RESTRICTED,EncounterState.QUARANTINED,EncounterState.REVOKED},
    EncounterState.RESTRICTED:{EncounterState.OBSERVED,EncounterState.QUARANTINED,EncounterState.REVOKED},
    EncounterState.QUARANTINED:{EncounterState.OBSERVED,EncounterState.REVOKED},
}

class PersistentEncounterRegistry:
    def __init__(self, store: SQLiteStore, ttl_seconds: int = 3600):
        if ttl_seconds < 1:
            raise ValueError("ttl_seconds must be positive")
        self.store,self.ttl = store,ttl_seconds

    def create(self, agent_id: str, *, now: datetime | None = None) -> Encounter:
        if not isinstance(agent_id,str) or not agent_id.strip():
            raise ValueError("agent_id required")
        current = now or datetime.now(timezone.utc)
        item = Encounter(str(uuid4()),agent_id,EncounterState.OBSERVED,current,current+timedelta(seconds=self.ttl))
        self.store.create_encounter_record({"encounter_id":item.encounter_id,"agent_id":item.agent_id,
            "state":item.state.value,"created_at":item.created_at.isoformat(),"expires_at":item.expires_at.isoformat(),
            "revision":item.revision,"evidence_refs":item.evidence_refs},
            audit_details={"agent_id":agent_id,"state":item.state.value})
        return item

    def transition(self, encounter_id: str, target: EncounterState, *, expected_revision: int,
                   evidence_ref: str | None = None, now: datetime | None = None) -> Encounter:
        item = self.get(encounter_id)
        if item is None:
            raise KeyError("unknown or expired encounter")
        current = now or datetime.now(timezone.utc)
        if item.revision != expected_revision:
            raise ValueError("stale encounter revision")
        if target not in _ALLOWED.get(item.state,set()):
            raise ValueError("invalid state transition")
        evidence = list(item.evidence_refs)
        if evidence_ref:
            evidence.append(evidence_ref)
        updated = {"encounter_id":item.encounter_id,"agent_id":item.agent_id,"state":target.value,
            "created_at":item.created_at.isoformat(),"expires_at":item.expires_at.isoformat(),
            "revision":item.revision+1,"evidence_refs":evidence}
        if not self.store.update_encounter_cas(updated,expected_revision=expected_revision,
            audit_details={"from":item.state.value,"to":target.value,"revision":updated["revision"],"evidence_ref":evidence_ref}):
            raise ValueError("concurrent encounter update; reload and retry")
        return self.get(encounter_id)

    def get(self, encounter_id: str) -> Encounter | None:
        record = self.store.load_encounter(encounter_id)
        if record is None:
            return None
        expires = datetime.fromisoformat(record["expires_at"])
        if expires <= datetime.now(timezone.utc):
            return None
        return Encounter(record["encounter_id"],record["agent_id"],EncounterState(record["state"]),
            datetime.fromisoformat(record["created_at"]),expires,record["evidence_refs"],record["revision"])
