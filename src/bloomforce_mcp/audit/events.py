"""Hash-chained audit records; durable protected storage is a deployment requirement."""
import hashlib,json
from datetime import datetime,timezone
from threading import RLock

class AuditLedger:
    def __init__(self): self._events=[]; self._lock=RLock()
    def append(self,event_type:str,subject_ref:str,details:dict|None=None)->dict:
        if not event_type.strip() or not subject_ref.strip(): raise ValueError("event_type and subject_ref required")
        with self._lock:
            previous=self._events[-1]["record_hash"] if self._events else "0"*64
            record={"sequence":len(self._events)+1,"timestamp":datetime.now(timezone.utc).isoformat(),
              "event_type":event_type,"subject_ref":subject_ref,"details":details or {},"previous_hash":previous}
            canonical=json.dumps(record,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
            record["record_hash"]=hashlib.sha256(canonical).hexdigest(); self._events.append(record)
            return dict(record)
    def verify(self)->bool:
        previous="0"*64
        for index,record in enumerate(self._events,1):
            if record["sequence"]!=index or record["previous_hash"]!=previous: return False
            content={k:v for k,v in record.items() if k!="record_hash"}
            digest=hashlib.sha256(json.dumps(content,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
            if digest!=record["record_hash"]: return False
            previous=digest
        return True
    def snapshot(self)->list[dict]:
        with self._lock: return [dict(x) for x in self._events]
