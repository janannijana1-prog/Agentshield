"""Hash-linked tamper-evident audit logging with verification and JSON/CSV export."""

from __future__ import annotations

import csv
import hashlib
import io
import time
import uuid
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from .database import AuditLogModel, jdump, jload

GENESIS_HASH = "0" * 64


def _iso_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def compute_record_hash(
    audit_id: str,
    timestamp: float,
    event_type: str,
    actor: str,
    session_id: Optional[str],
    action: str,
    outcome: str,
    details_json: str,
    prev_hash: str,
) -> str:
    material = f"{audit_id}|{timestamp:.6f}|{event_type}|{actor}|{session_id or ''}|{action}|{outcome}|{details_json}|{prev_hash}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class AuditLogger:
    """Appends SHA-256 hash-chained audit records and detects tampering."""

    def log(
        self,
        db: Session,
        event_type: str,
        actor: str,
        action: str,
        outcome: str,
        session_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        last = db.query(AuditLogModel).order_by(AuditLogModel.seq_id.desc()).first()
        prev_hash = last.record_hash if last else GENESIS_HASH

        audit_id = f"AUD-{uuid.uuid4().hex[:10].upper()}"
        ts = time.time()
        iso = _iso_now()
        details_json = jdump(details or {})
        record_hash = compute_record_hash(
            audit_id=audit_id,
            timestamp=ts,
            event_type=event_type,
            actor=actor,
            session_id=session_id,
            action=action,
            outcome=outcome,
            details_json=details_json,
            prev_hash=prev_hash,
        )

        row = AuditLogModel(
            audit_id=audit_id,
            timestamp=ts,
            iso_time=iso,
            event_type=event_type,
            actor=actor,
            session_id=session_id,
            action=action,
            outcome=outcome,
            details_json=details_json,
            prev_hash=prev_hash,
            record_hash=record_hash,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return self._serialize(row)

    def _serialize(self, r: AuditLogModel) -> Dict[str, Any]:
        return {
            "seq_id": r.seq_id,
            "audit_id": r.audit_id,
            "timestamp": r.timestamp,
            "iso_time": r.iso_time,
            "event_type": r.event_type,
            "actor": r.actor,
            "session_id": r.session_id,
            "action": r.action,
            "outcome": r.outcome,
            "details": jload(r.details_json, {}),
            "prev_hash": r.prev_hash,
            "record_hash": r.record_hash,
        }

    def list_logs(
        self,
        db: Session,
        event_type: Optional[str] = None,
        session_id: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 250,
    ) -> List[Dict[str, Any]]:
        q = db.query(AuditLogModel)
        if event_type and event_type != "ALL":
            q = q.filter(AuditLogModel.event_type == event_type)
        if session_id and session_id != "ALL":
            q = q.filter(AuditLogModel.session_id == session_id)
        rows = q.order_by(AuditLogModel.seq_id.desc()).limit(limit).all()
        out = [self._serialize(r) for r in rows]
        if search:
            needle = search.lower()
            out = [
                x
                for x in out
                if needle
                in f"{x['audit_id']} {x['event_type']} {x['actor']} {x['session_id'] or ''} {x['action']} {x['outcome']}".lower()
            ]
        return out

    def verify_chain(self, db: Session) -> Dict[str, Any]:
        rows = db.query(AuditLogModel).order_by(AuditLogModel.seq_id.asc()).all()
        expected_prev = GENESIS_HASH
        broken_records: List[Dict[str, Any]] = []

        for r in rows:
            recomputed = compute_record_hash(
                audit_id=r.audit_id,
                timestamp=r.timestamp,
                event_type=r.event_type,
                actor=r.actor,
                session_id=r.session_id,
                action=r.action,
                outcome=r.outcome,
                details_json=r.details_json,
                prev_hash=r.prev_hash,
            )
            if r.prev_hash != expected_prev:
                broken_records.append(
                    {
                        "seq_id": r.seq_id,
                        "audit_id": r.audit_id,
                        "reason": "prev_hash chain break (insertion/deletion/reorder detected)",
                    }
                )
            elif r.record_hash != recomputed:
                broken_records.append(
                    {
                        "seq_id": r.seq_id,
                        "audit_id": r.audit_id,
                        "reason": "record_hash mismatch (record content modified after signing)",
                    }
                )
            expected_prev = r.record_hash

        return {
            "intact": len(broken_records) == 0,
            "total_records": len(rows),
            "head_hash": expected_prev,
            "broken_records": broken_records,
        }

    def export_csv(self, db: Session) -> str:
        logs = list(reversed(self.list_logs(db, limit=2000)))
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "seq_id",
                "audit_id",
                "iso_time",
                "event_type",
                "actor",
                "session_id",
                "action",
                "outcome",
                "prev_hash",
                "record_hash",
            ]
        )
        for item in logs:
            writer.writerow(
                [
                    item["seq_id"],
                    item["audit_id"],
                    item["iso_time"],
                    item["event_type"],
                    item["actor"],
                    item["session_id"] or "",
                    item["action"],
                    item["outcome"],
                    item["prev_hash"],
                    item["record_hash"],
                ]
            )
        return buf.getvalue()
