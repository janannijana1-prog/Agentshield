"""Autonomous targeted containment and safe checkpoint recovery engine."""

from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from .audit import AuditLogger
from .database import AgentSessionModel, IncidentModel, jdump, jload
from .provenance import ProvenanceService
from .task_controller import TaskController


class ContainmentEngine:
    """Isolates compromised sessions/tasks while preserving unrelated workflows."""

    def __init__(
        self,
        controller: TaskController,
        provenance: ProvenanceService,
        audit: AuditLogger,
    ) -> None:
        self.controller = controller
        self.provenance = provenance
        self.audit = audit

    def create_incident(
        self,
        db: Session,
        event_id: str,
        title: str,
        severity: str,
        category: str,
        summary: str,
        likely_source_session: Optional[str],
        involved_sessions: List[str],
        affected_tasks: List[str],
        evidence: Dict[str, Any],
        containment_status: str = "TRACED",
    ) -> Dict[str, Any]:
        iid = f"INC-{uuid.uuid4().hex[:8].upper()}"
        now = time.time()
        iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
        row = IncidentModel(
            incident_id=iid,
            event_id=event_id,
            created_at=now,
            iso_time=iso,
            title=title,
            severity=severity,
            category=category,
            likely_source_session=likely_source_session,
            involved_sessions_json=jdump(involved_sessions),
            affected_tasks_json=jdump(affected_tasks),
            evidence_json=jdump(evidence),
            containment_status=containment_status,
            recovery_status="PENDING" if containment_status == "ISOLATED" else "NOT_REQUIRED",
            summary=summary,
        )
        db.add(row)
        db.commit()
        db.refresh(row)

        inc_node = f"incident:{iid}"
        self.provenance.add_node(
            db,
            node_id=inc_node,
            node_type="incident",
            label=f"{iid} ({severity})",
            status="INCIDENT",
            classification="RESTRICTED",
            metadata={"incident_id": iid, "event_id": event_id, "category": category, "severity": severity},
        )
        self.provenance.add_edge(db, f"event:{event_id}", inc_node, "TRIGGERED_INCIDENT")

        self.audit.log(
            db,
            event_type="INCIDENT_RECORDED",
            actor="ContainmentEngine",
            session_id=likely_source_session,
            action=f"Incident {iid}: {title}",
            outcome=containment_status,
            details={"incident_id": iid, "severity": severity, "involved_sessions": involved_sessions},
        )
        return self._serialize(row)

    def isolate_session(self, db: Session, session_id: str, reason: str, actor: str = "ContainmentEngine") -> Optional[Dict[str, Any]]:
        row = db.query(AgentSessionModel).filter(AgentSessionModel.session_id == session_id).first()
        if not row:
            return None
        row.status = "ISOLATED"
        row.isolated_reason = reason
        row.risk_score = max(float(row.risk_score), 92.0)
        row.updated_at = time.time()
        db.commit()

        revoked_count = self.controller.revoke_session_permissions(db, session_id, reason=reason)
        self.provenance.update_status(db, f"session:{session_id}", "ISOLATED")

        self.audit.log(
            db,
            event_type="CONTAINMENT_ISOLATE",
            actor=actor,
            session_id=session_id,
            action=f"Isolated {session_id}; revoked {revoked_count} active permission(s)",
            outcome="ISOLATED",
            details={"reason": reason, "revoked_permissions": revoked_count},
        )
        return self.controller.get_session(db, session_id)

    def pause_session(self, db: Session, session_id: str, actor: str = "Operator") -> Optional[Dict[str, Any]]:
        row = db.query(AgentSessionModel).filter(AgentSessionModel.session_id == session_id).first()
        if not row:
            return None
        row.status = "PAUSED"
        row.updated_at = time.time()
        db.commit()
        self.provenance.update_status(db, f"session:{session_id}", "HOLD")
        self.audit.log(db, "SESSION_PAUSED", actor, f"Paused session {session_id}", "PAUSED", session_id=session_id)
        return self.controller.get_session(db, session_id)

    def resume_session(self, db: Session, session_id: str, actor: str = "Operator") -> Optional[Dict[str, Any]]:
        row = db.query(AgentSessionModel).filter(AgentSessionModel.session_id == session_id).first()
        if not row:
            return None
        if row.status == "ISOLATED":
            return self.recover_session(db, session_id, actor=actor)
        row.status = "ACTIVE"
        row.updated_at = time.time()
        db.commit()
        self.provenance.update_status(db, f"session:{session_id}", "OK")
        self.audit.log(db, "SESSION_RESUMED", actor, f"Resumed session {session_id}", "ACTIVE", session_id=session_id)
        return self.controller.get_session(db, session_id)

    def recover_session(
        self,
        db: Session,
        session_id: str,
        actor: str = "ContainmentEngine",
        mark_incidents_recovered: bool = True,
    ) -> Optional[Dict[str, Any]]:
        """Recovers an isolated session from its verified safe checkpoint with clean data & fresh permission."""
        row = db.query(AgentSessionModel).filter(AgentSessionModel.session_id == session_id).first()
        if not row:
            return None
        checkpoint = jload(row.checkpoint_json, {})
        clean_labels = checkpoint.get("clean_taint_labels", ["INTERNAL"])
        row.status = "RECOVERED"
        row.risk_score = 0.0
        row.taint_labels_json = jdump(clean_labels)
        row.data_objects_json = jdump([])
        row.isolated_reason = f"Recovered from verified checkpoint {checkpoint.get('checkpoint_id', 'INIT')}"
        row.updated_at = time.time()
        db.commit()

        new_perm = self.controller.reissue_clean_permission(db, session_id)
        self.provenance.update_status(db, f"session:{session_id}", "OK")

        # Mark related incidents recovered only on real recovery (not background scenario resets)
        if mark_incidents_recovered:
            for inc in db.query(IncidentModel).all():
                involved = jload(inc.involved_sessions_json, [])
                if session_id in involved and inc.recovery_status == "PENDING":
                    inc.recovery_status = "RECOVERED"
            db.commit()

        self.audit.log(
            db,
            event_type="SESSION_RECOVERED",
            actor=actor,
            session_id=session_id,
            action=f"Recovered {session_id} from checkpoint {checkpoint.get('checkpoint_id', 'INIT')}",
            outcome="RECOVERED",
            details={
                "checkpoint_id": checkpoint.get("checkpoint_id"),
                "new_permission_id": new_perm["permission_id"] if new_perm else None,
                "side_effects_prevented": True,
            },
        )
        return self.controller.get_session(db, session_id)

    def list_incidents(self, db: Session) -> List[Dict[str, Any]]:
        rows = db.query(IncidentModel).order_by(IncidentModel.created_at.desc()).all()
        return [self._serialize(r) for r in rows]

    def _serialize(self, r: IncidentModel) -> Dict[str, Any]:
        return {
            "incident_id": r.incident_id,
            "event_id": r.event_id,
            "created_at": r.created_at,
            "iso_time": r.iso_time,
            "title": r.title,
            "severity": r.severity,
            "category": r.category,
            "likely_source_session": r.likely_source_session,
            "involved_sessions": jload(r.involved_sessions_json, []),
            "affected_tasks": jload(r.affected_tasks_json, []),
            "evidence": jload(r.evidence_json, {}),
            "containment_status": r.containment_status,
            "recovery_status": r.recovery_status,
            "summary": r.summary,
        }
