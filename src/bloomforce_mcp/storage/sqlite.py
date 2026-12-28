"""SQLite persistence with restrictive file permissions and tamper-evident audit rows.

SQLite durability is not equivalent to encrypted or immutable storage. Deployments
must protect the volume, backups, host, and signing keys independently.
"""
from __future__ import annotations
import hashlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

_ZERO_HASH = "0" * 64
_GRANT_SIGNED_FIELDS = ("grant_id", "agent_id", "task_id", "capability", "resource",
                       "issued_at", "expires_at", "policy_version", "issuer_key_id",
                       "signature_b64")

def grant_record_fingerprint(grant: dict[str, Any]) -> str:
    """Fingerprint every signed grant field plus its signature for atomic claim binding."""
    try:
        signed_record = {key: grant[key] for key in _GRANT_SIGNED_FIELDS}
    except (KeyError, TypeError) as exc:
        raise ValueError("incomplete signed grant record") from exc
    return hashlib.sha256(_canonical(signed_record)).hexdigest()

def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

class SQLiteStore:
    """Thread-safe SQLite repository for encounters, keys, grants, nonces and audit."""
    def __init__(self, path: str | Path):
        self.path = str(path)
        if self.path != ":memory:":
            target = Path(self.path)
            target.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_RDWR | os.O_CREAT
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                fd = os.open(self.path, flags, 0o600)
            except OSError as exc:
                raise ValueError("database path must be a regular, non-symlink file") from exc
            try:
                import stat
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ValueError("database path must be a regular file")
                if hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
                else:
                    os.chmod(self.path, 0o600)
            finally:
                os.close(fd)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, timeout=10, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.executescript("""
            CREATE TABLE IF NOT EXISTS encounters (
              encounter_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, state TEXT NOT NULL,
              created_at TEXT NOT NULL, expires_at TEXT NOT NULL, revision INTEGER NOT NULL,
              evidence_refs_json TEXT NOT NULL DEFAULT '[]');
            CREATE TABLE IF NOT EXISTS identity_keys (
              agent_id TEXT NOT NULL, key_id TEXT NOT NULL, public_key_b64 TEXT NOT NULL,
              enrolled_at TEXT NOT NULL, expires_at TEXT NOT NULL, enrollment_authority TEXT NOT NULL,
              revoked_at TEXT, revocation_reason TEXT, PRIMARY KEY(agent_id,key_id));
            CREATE TABLE IF NOT EXISTS capability_grants (
              grant_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, task_id TEXT NOT NULL,
              capability TEXT NOT NULL, resource TEXT NOT NULL, issued_at TEXT NOT NULL,
              expires_at TEXT NOT NULL, policy_version TEXT NOT NULL, issuer_key_id TEXT NOT NULL,
              signature_b64 TEXT NOT NULL, revoked_at TEXT, revocation_reason TEXT);
            CREATE TABLE IF NOT EXISTS consumed_nonces (
              agent_id TEXT NOT NULL, nonce TEXT NOT NULL, expires_at REAL NOT NULL,
              PRIMARY KEY(agent_id,nonce));
            CREATE TABLE IF NOT EXISTS audit_events (
              sequence INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
              event_type TEXT NOT NULL, subject_ref TEXT NOT NULL, details_json TEXT NOT NULL,
              previous_hash TEXT NOT NULL, record_hash TEXT NOT NULL UNIQUE);
            CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events
              BEGIN SELECT RAISE(ABORT,'audit rows are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events
              BEGIN SELECT RAISE(ABORT,'audit rows are append-only'); END;
            """)
        self._secure_files()

    def _secure_files(self) -> None:
        if self.path == ":memory:":
            return
        for candidate in (self.path, self.path + "-wal", self.path + "-shm"):
            if os.path.exists(candidate):
                os.chmod(candidate, 0o600)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def save_encounter(self, item: dict[str, Any]) -> None:
        """Create an encounter through the audited path; never silently overwrite state."""
        self.create_encounter_record(item, audit_details={"source":"save_encounter"})

    def update_encounter_cas(self, item: dict[str, Any], *, expected_revision: int) -> bool:
        """Atomically update an encounter only when its revision still matches."""
        with self._lock:
            cur = self._db.execute("""UPDATE encounters SET state=?,expires_at=?,revision=?,evidence_refs_json=?
              WHERE encounter_id=? AND revision=?""",
              (item["state"],item["expires_at"],int(item["revision"]),_canonical(item.get("evidence_refs",[])).decode(),
               item["encounter_id"],int(expected_revision)))
            self._secure_files()
            return cur.rowcount == 1

    def load_encounter(self, encounter_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM encounters WHERE encounter_id=?", (encounter_id,)).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["evidence_refs"] = json.loads(result.pop("evidence_refs_json"))
        return result

    def _append_audit_tx(self, event_type: str, subject_ref: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self.verify_audit():
            raise RuntimeError("AUDIT_CHAIN_INVALID; refusing to append")
        row = self._db.execute("SELECT sequence,record_hash FROM audit_events ORDER BY sequence DESC LIMIT 1").fetchone()
        previous = row["record_hash"] if row else _ZERO_HASH
        sequence = (row["sequence"] + 1) if row else 1
        from datetime import datetime, timezone
        record = {"sequence":sequence,"timestamp":datetime.now(timezone.utc).isoformat(),
                  "event_type":event_type,"subject_ref":subject_ref,"details":details or {},
                  "previous_hash":previous}
        digest = hashlib.sha256(_canonical(record)).hexdigest()
        self._db.execute("INSERT INTO audit_events(sequence,timestamp,event_type,subject_ref,details_json,previous_hash,record_hash) VALUES(?,?,?,?,?,?,?)",
            (sequence,record["timestamp"],event_type,subject_ref,_canonical(details or {}).decode(),previous,digest))
        return {**record,"record_hash":digest}

    def append_audit(self, event_type: str, subject_ref: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
        if not isinstance(event_type,str) or not event_type.strip() or not isinstance(subject_ref,str) or not subject_ref.strip():
            raise ValueError("event_type and subject_ref required")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                record = self._append_audit_tx(event_type,subject_ref,details)
                self._db.execute("COMMIT")
                self._secure_files()
                return record
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def create_encounter_record(self, item: dict[str, Any], *, audit_details: dict[str, Any] | None = None) -> None:
        required = ("encounter_id","agent_id","state","created_at","expires_at","revision")
        if any(key not in item for key in required):
            raise ValueError("encounter fields missing")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute("INSERT INTO encounters VALUES(?,?,?,?,?,?,?)",
                    (item["encounter_id"],item["agent_id"],item["state"],item["created_at"],item["expires_at"],
                     int(item["revision"]),_canonical(item.get("evidence_refs",[])).decode()))
                self._append_audit_tx("ENCOUNTER_CREATED",item["encounter_id"],audit_details or {})
                self._db.execute("COMMIT")
                self._secure_files()
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def update_encounter_cas(self, item: dict[str, Any], *, expected_revision: int,
                             audit_details: dict[str, Any] | None = None) -> bool:
        """Atomically update an encounter and append its audit event on revision match."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                cur = self._db.execute("""UPDATE encounters SET state=?,expires_at=?,revision=?,evidence_refs_json=?
                  WHERE encounter_id=? AND revision=?""",
                  (item["state"],item["expires_at"],int(item["revision"]),_canonical(item.get("evidence_refs",[])).decode(),
                   item["encounter_id"],int(expected_revision)))
                if cur.rowcount == 1:
                    self._append_audit_tx("ENCOUNTER_TRANSITIONED",item["encounter_id"],audit_details or {})
                self._db.execute("COMMIT")
                self._secure_files()
                return cur.rowcount == 1
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def audit_snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM audit_events ORDER BY sequence").fetchall()
        return [{"sequence": r["sequence"], "timestamp": r["timestamp"], "event_type": r["event_type"],
                 "subject_ref": r["subject_ref"], "details": json.loads(r["details_json"]),
                 "previous_hash": r["previous_hash"], "record_hash": r["record_hash"]} for r in rows]

    def verify_audit(self) -> bool:
        previous = _ZERO_HASH
        for index, record in enumerate(self.audit_snapshot(), 1):
            if record["sequence"] != index or record["previous_hash"] != previous:
                return False
            body = {k: v for k, v in record.items() if k != "record_hash"}
            digest = hashlib.sha256(_canonical(body)).hexdigest()
            if digest != record["record_hash"]:
                return False
            previous = digest
        return True

    def enroll_key(self, *, agent_id: str, key_id: str, public_key_b64: str, enrolled_at: str,
                   expires_at: str, enrollment_authority: str) -> None:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute("INSERT INTO identity_keys(agent_id,key_id,public_key_b64,enrolled_at,expires_at,enrollment_authority) VALUES(?,?,?,?,?,?)",
                    (agent_id,key_id,public_key_b64,enrolled_at,expires_at,enrollment_authority))
                self._append_audit_tx("IDENTITY_KEY_ENROLLED",f"{agent_id}:{key_id}",{"enrollment_authority":enrollment_authority})
                self._db.execute("COMMIT")
                self._secure_files()
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def get_key(self, agent_id: str, key_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM identity_keys WHERE agent_id=? AND key_id=?", (agent_id,key_id)).fetchone()
        return dict(row) if row else None

    def revoke_key(self, agent_id: str, key_id: str, reason: str) -> bool:
        from datetime import datetime, timezone
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                cur = self._db.execute("UPDATE identity_keys SET revoked_at=?,revocation_reason=? WHERE agent_id=? AND key_id=? AND revoked_at IS NULL",
                    (datetime.now(timezone.utc).isoformat(),reason,agent_id,key_id))
                if cur.rowcount == 1:
                    self._append_audit_tx("IDENTITY_KEY_REVOKED",f"{agent_id}:{key_id}",{"reason":reason})
                self._db.execute("COMMIT")
                self._secure_files()
                return cur.rowcount == 1
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def claim_enforcement(self, *, agent_id: str, key_id: str, grant_id: str, task_id: str,
                          capability: str, resource: str, request_id: str,
                          grant_fingerprint: str, nonce_expires_at: float, now: float) -> bool:
        """Atomically re-check the exact verified grant, consume request ID, and audit authorization."""
        from datetime import datetime, timezone
        current = datetime.fromtimestamp(now,timezone.utc)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                key = self._db.execute("SELECT * FROM identity_keys WHERE agent_id=? AND key_id=?",
                                       (agent_id,key_id)).fetchone()
                grant = self._db.execute("SELECT * FROM capability_grants WHERE grant_id=?",
                                         (grant_id,)).fetchone()
                if key is None or key["revoked_at"] or datetime.fromisoformat(key["expires_at"].replace("Z","+00:00")) <= current:
                    self._db.execute("ROLLBACK"); return False
                if grant is None or grant["revoked_at"]:
                    self._db.execute("ROLLBACK"); return False
                if not isinstance(grant_fingerprint, str) or not grant_fingerprint:
                    self._db.execute("ROLLBACK"); return False
                if grant_record_fingerprint(dict(grant)) != grant_fingerprint:
                    self._db.execute("ROLLBACK"); return False
                if datetime.fromisoformat(grant["issued_at"].replace("Z","+00:00")) > current or datetime.fromisoformat(grant["expires_at"].replace("Z","+00:00")) <= current:
                    self._db.execute("ROLLBACK"); return False
                if (grant["agent_id"],grant["task_id"],grant["capability"],grant["resource"]) != (agent_id,task_id,capability,resource):
                    self._db.execute("ROLLBACK"); return False
                self._db.execute("DELETE FROM consumed_nonces WHERE expires_at<=?",(now,))
                self._db.execute("INSERT INTO consumed_nonces(agent_id,nonce,expires_at) VALUES(?,?,?)",
                                 (agent_id,"enforce:"+request_id,nonce_expires_at))
                self._append_audit_tx("CAPABILITY_AUTHORIZED",grant_id,{"agent_id":agent_id,"task_id":task_id,
                    "capability":capability,"resource":resource,"request_id":request_id})
                self._db.execute("COMMIT")
                self._secure_files()
                return True
            except sqlite3.IntegrityError:
                self._db.execute("ROLLBACK")
                return False
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def claim_nonce(self, agent_id: str, nonce: str, expires_at: float, *, now: float | None = None) -> bool:
        current = time.time() if now is None else now
        if not agent_id or not nonce or expires_at <= current:
            return False
        with self._lock:
            self._db.execute("DELETE FROM consumed_nonces WHERE expires_at<=?", (current,))
            try:
                self._db.execute("INSERT INTO consumed_nonces(agent_id,nonce,expires_at) VALUES(?,?,?)", (agent_id,nonce,expires_at))
                self._secure_files()
                return True
            except sqlite3.IntegrityError:
                return False

    def save_grant(self, grant: dict[str, Any]) -> None:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute("""INSERT INTO capability_grants(grant_id,agent_id,task_id,capability,resource,issued_at,expires_at,policy_version,issuer_key_id,signature_b64)
                  VALUES(?,?,?,?,?,?,?,?,?,?)""", tuple(grant[k] for k in ("grant_id","agent_id","task_id","capability","resource","issued_at","expires_at","policy_version","issuer_key_id","signature_b64")))
                self._append_audit_tx("CAPABILITY_GRANT_ISSUED",grant["grant_id"],{"agent_id":grant["agent_id"],"capability":grant["capability"],"resource":grant["resource"]})
                self._db.execute("COMMIT")
                self._secure_files()
            except Exception:
                self._db.execute("ROLLBACK")
                raise

    def get_grant(self, grant_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM capability_grants WHERE grant_id=?", (grant_id,)).fetchone()
        return dict(row) if row else None

    def revoke_grant(self, grant_id: str, reason: str) -> bool:
        from datetime import datetime, timezone
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                cur = self._db.execute("UPDATE capability_grants SET revoked_at=?,revocation_reason=? WHERE grant_id=? AND revoked_at IS NULL",
                    (datetime.now(timezone.utc).isoformat(),reason,grant_id))
                if cur.rowcount == 1:
                    self._append_audit_tx("CAPABILITY_GRANT_REVOKED",grant_id,{"reason":reason})
                self._db.execute("COMMIT")
                self._secure_files()
                return cur.rowcount == 1
            except Exception:
                self._db.execute("ROLLBACK")
                raise
