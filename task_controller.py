"""Task Controller: issues narrowly scoped, expiring permissions (default-deny)."""

from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from .audit import AuditLogger
from .database import AgentSessionModel, PermissionModel, jdump, jload
from .policy_engine import PolicyStore


class TaskController:
    """Manages agent sessions, scoped expiring permissions, and safe checkpoints."""

    def __init__(self, policy_store: PolicyStore, audit: AuditLogger) -> None:
        self.policy_store = policy_store
        self.audit = audit

    def create_session_with_permission(
        self,
        db: Session,
        session_id: str,
        agent_id: str,
        agent_name: str,
        agent_role: str,
        task_id: str,
        task_title: str,
        approved_tools: Optional[List[str]] = None,
        permitted_actions: Optional[List[str]] = None,
        allowed_classifications: Optional[List[str]] = None,
        authorized_destinations: Optional[List[str]] = None,
        ttl_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        policy = self.policy_store.get_policy(db)
        ap = policy["agent_policies"].get(agent_id, {})
        now = time.time()
        ttl = ttl_seconds if ttl_seconds is not None else int(policy["default_permission_ttl_seconds"])

        tools = approved_tools if approved_tools is not None else list(ap.get("approved_tools", []))
        actions = permitted_actions if permitted_actions is not None else list(ap.get("permitted_actions", []))
        classes = allowed_classifications if allowed_classifications is not None else list(ap.get("allowed_classifications", ["PUBLIC", "INTERNAL"]))
        dests = authorized_destinations if authorized_destinations is not None else list(ap.get("authorized_destinations", ["synaptix.internal", "internal"]))

        checkpoint = {
            "checkpoint_id": f"CHK-{session_id}-INIT",
            "created_at": now,
            "task_title": task_title,
            "clean_taint_labels": ["INTERNAL"],
            "completed_steps": [],
            "safe_data_objects": [],
        }

        sess = AgentSessionModel(
            session_id=session_id,
            agent_id=agent_id,
            agent_name=agent_name,
            agent_role=agent_role,
            task_id=task_id,
            task_title=task_title,
            status="ACTIVE",
            risk_score=0.0,
            taint_labels_json=jdump(["INTERNAL"]),
            data_objects_json=jdump([]),
            checkpoint_json=jdump(checkpoint),
            execution_history_json=jdump([]),
            isolated_reason=None,
            created_at=now,
            updated_at=now,
        )
        db.merge(sess)

        perm = self._issue_permission_row(
            db=db,
            agent_id=agent_id,
            session_id=session_id,
            task_id=task_id,
            approved_tools=tools,
            permitted_actions=actions,
            allowed_classifications=classes,
            authorized_destinations=dests,
            ttl_seconds=ttl,
        )
        db.commit()

        self.audit.log(
            db,
            event_type="TASK_CREATED",
            actor="TaskController",
            session_id=session_id,
            action=f"Created task {task_id}: {task_title}",
            outcome="ACTIVE",
            details={"agent_id": agent_id, "permission_id": perm["permission_id"]},
        )
        self.audit.log(
            db,
            event_type="PERMISSION_ISSUED",
            actor="TaskController",
            session_id=session_id,
            action=f"Issued scoped permission {perm['permission_id']} (TTL {ttl}s)",
            outcome="ISSUED",
            details=perm,
        )
        return self.get_session(db, session_id)  # type: ignore[return-value]

    def _issue_permission_row(
        self,
        db: Session,
        agent_id: str,
        session_id: str,
        task_id: str,
        approved_tools: List[str],
        permitted_actions: List[str],
        allowed_classifications: List[str],
        authorized_destinations: List[str],
        ttl_seconds: int,
    ) -> Dict[str, Any]:
        now = time.time()
        pid = f"PERM-{session_id}-{uuid.uuid4().hex[:6].upper()}"
        row = PermissionModel(
            permission_id=pid,
            agent_id=agent_id,
            session_id=session_id,
            task_id=task_id,
            approved_tools_json=jdump(approved_tools),
            permitted_actions_json=jdump(permitted_actions),
            allowed_classifications_json=jdump(allowed_classifications),
            authorized_destinations_json=jdump(authorized_destinations),
            issued_at=now,
            expires_at=now + ttl_seconds,
            revoked=False,
            revoked_reason=None,
        )
        db.add(row)
        db.flush()
        return self._serialize_permission(row)

    def reissue_clean_permission(self, db: Session, session_id: str, ttl_seconds: Optional[int] = None) -> Optional[Dict[str, Any]]:
        sess = db.query(AgentSessionModel).filter(AgentSessionModel.session_id == session_id).first()
        if not sess:
            return None
        # Revoke old permissions first to prevent replay / side effects
        for old in db.query(PermissionModel).filter(PermissionModel.session_id == session_id, PermissionModel.revoked == False).all():  # noqa: E712
            old.revoked = True
            old.revoked_reason = "Rotated during safe checkpoint recovery"
        policy = self.policy_store.get_policy(db)
        ap = policy["agent_policies"].get(sess.agent_id, {})
        ttl = ttl_seconds if ttl_seconds is not None else int(policy["default_permission_ttl_seconds"])
        perm = self._issue_permission_row(
            db=db,
            agent_id=sess.agent_id,
            session_id=sess.session_id,
            task_id=sess.task_id,
            approved_tools=list(ap.get("approved_tools", [])),
            permitted_actions=list(ap.get("permitted_actions", [])),
            allowed_classifications=list(ap.get("allowed_classifications", ["PUBLIC", "INTERNAL"])),
            authorized_destinations=list(ap.get("authorized_destinations", ["synaptix.internal", "internal"])),
            ttl_seconds=ttl,
        )
        db.commit()
        return perm

    def get_active_permission(self, db: Session, session_id: str) -> Optional[Dict[str, Any]]:
        row = (
            db.query(PermissionModel)
            .filter(PermissionModel.session_id == session_id)
            .order_by(PermissionModel.issued_at.desc())
            .first()
        )
        return self._serialize_permission(row) if row else None

    def revoke_session_permissions(self, db: Session, session_id: str, reason: str) -> int:
        rows = (
            db.query(PermissionModel)
            .filter(PermissionModel.session_id == session_id, PermissionModel.revoked == False)  # noqa: E712
            .all()
        )
        for r in rows:
            r.revoked = True
            r.revoked_reason = reason
        db.commit()
        return len(rows)

    def get_session(self, db: Session, session_id: str) -> Optional[Dict[str, Any]]:
        row = db.query(AgentSessionModel).filter(AgentSessionModel.session_id == session_id).first()
        if not row:
            return None
        return self._serialize_session(db, row)

    def list_sessions(self, db: Session) -> List[Dict[str, Any]]:
        rows = db.query(AgentSessionModel).order_by(AgentSessionModel.created_at.asc()).all()
        return [self._serialize_session(db, r) for r in rows]

    def append_history(self, db: Session, session_id: str, entry: Dict[str, Any]) -> None:
        row = db.query(AgentSessionModel).filter(AgentSessionModel.session_id == session_id).first()
        if not row:
            return
        hist = jload(row.execution_history_json, [])
        hist.insert(0, entry)
        row.execution_history_json = jdump(hist[:25])
        row.updated_at = time.time()
        db.commit()

    def attach_data_object(self, db: Session, session_id: str, data_obj: Dict[str, Any]) -> None:
        row = db.query(AgentSessionModel).filter(AgentSessionModel.session_id == session_id).first()
        if not row:
            return
        objs = jload(row.data_objects_json, [])
        objs.append(data_obj)
        row.data_objects_json = jdump(objs[-20:])
        labels = jload(row.taint_labels_json, [])
        for c in data_obj.get("classifications", []):
            if c not in labels:
                labels.append(c)
        row.taint_labels_json = jdump(labels)
        row.updated_at = time.time()
        db.commit()

    def _serialize_permission(self, r: PermissionModel) -> Dict[str, Any]:
        remaining = max(0, int(r.expires_at - time.time()))
        expired = time.time() > r.expires_at
        return {
            "permission_id": r.permission_id,
            "agent_id": r.agent_id,
            "session_id": r.session_id,
            "task_id": r.task_id,
            "approved_tools": jload(r.approved_tools_json, []),
            "permitted_actions": jload(r.permitted_actions_json, []),
            "allowed_classifications": jload(r.allowed_classifications_json, []),
            "authorized_destinations": jload(r.authorized_destinations_json, []),
            "issued_at": r.issued_at,
            "expires_at": r.expires_at,
            "seconds_remaining": remaining,
            "expired": expired,
            "revoked": bool(r.revoked),
            "revoked_reason": r.revoked_reason,
        }

    def _serialize_session(self, db: Session, r: AgentSessionModel) -> Dict[str, Any]:
        perm = self.get_active_permission(db, r.session_id)
        return {
            "session_id": r.session_id,
            "agent_id": r.agent_id,
            "agent_name": r.agent_name,
            "agent_role": r.agent_role,
            "task_id": r.task_id,
            "task_title": r.task_title,
            "status": r.status,
            "risk_score": round(float(r.risk_score), 1),
            "taint_labels": jload(r.taint_labels_json, []),
            "data_objects": jload(r.data_objects_json, []),
            "checkpoint": jload(r.checkpoint_json, {}),
            "execution_history": jload(r.execution_history_json, []),
            "isolated_reason": r.isolated_reason,
            "permission": perm,
            "created_at": r.created_at,
            "updated_at": r.updated_at,
        }
