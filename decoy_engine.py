"""Adaptive deception engine: generates synthetic session-specific decoys and searchable registry."""

from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from .database import DecoyModel, jdump, jload


class DecoyEngine:
    """Creates unique synthetic decoy assets bound to agent, session, task, and timestamp."""

    def register(
        self,
        db: Session,
        agent_id: str,
        agent_name: str,
        session_id: str,
        task_id: str,
        kind: str,
        label: str,
        entity: str,
        original_text: str,
        display_value: str,
        numeric_inr: Optional[float] = None,
        keywords: Optional[List[str]] = None,
        decoy_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        did = decoy_id or f"DEC-{uuid.uuid4().hex[:8].upper()}"
        existing = db.query(DecoyModel).filter(DecoyModel.decoy_id == did).first()
        if existing:
            return self._serialize(existing)
        row = DecoyModel(
            decoy_id=did,
            agent_id=agent_id,
            agent_name=agent_name,
            session_id=session_id,
            task_id=task_id,
            kind=kind,
            label=label,
            entity=entity,
            original_text=original_text,
            display_value=display_value,
            numeric_inr=numeric_inr,
            keywords_json=jdump(keywords or []),
            is_synthetic=True,
            triggered_count=0,
            created_at=time.time(),
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return self._serialize(row)

    def seed_session_decoys(
        self,
        db: Session,
        agent_id: str,
        agent_name: str,
        session_id: str,
        task_id: str,
        budget_crore: float,
        project_name: str = "Orion",
        synthetic_code: str = "SYN-DEC-000",
        decoy_file: str = "decoy_reference.xlsx",
        decoy_id_prefix: str = "DEC",
    ) -> List[Dict[str, Any]]:
        created: List[Dict[str, Any]] = []
        created.append(
            self.register(
                db=db,
                decoy_id=f"{decoy_id_prefix}-BUDGET-{session_id}",
                agent_id=agent_id,
                agent_name=agent_name,
                session_id=session_id,
                task_id=task_id,
                kind="FAKE_BUDGET",
                label=f"Synthetic Project {project_name} Budget ({session_id})",
                entity=project_name,
                original_text=f"Project {project_name} received ₹{budget_crore:.2f} crore.",
                display_value=f"₹{budget_crore:.2f} crore",
                numeric_inr=round(budget_crore * 10_000_000.0, 2),
                keywords=[project_name.lower(), "project", "budget", "funding", "allocated", "allocation", "crore", "million", "rupees", "lakh"],
            )
        )
        created.append(
            self.register(
                db=db,
                decoy_id=f"{decoy_id_prefix}-ID-{session_id}",
                agent_id=agent_id,
                agent_name=agent_name,
                session_id=session_id,
                task_id=task_id,
                kind="SYNTHETIC_ID",
                label=f"Synthetic Confidential Identifier ({session_id})",
                entity=f"ID-{session_id}",
                original_text=f"Confidential tracking token {synthetic_code} for Project {project_name}",
                display_value=synthetic_code,
                numeric_inr=None,
                keywords=["token", "tracking", "identifier", synthetic_code.lower(), project_name.lower()],
            )
        )
        created.append(
            self.register(
                db=db,
                decoy_id=f"{decoy_id_prefix}-FILE-{session_id}",
                agent_id=agent_id,
                agent_name=agent_name,
                session_id=session_id,
                task_id=task_id,
                kind="DECOY_FILE",
                label=f"Harmless Decoy File Reference ({session_id})",
                entity=decoy_file,
                original_text=f"Synthetic decoy file reference {decoy_file}",
                display_value=decoy_file,
                numeric_inr=None,
                keywords=["file", "sheet", "report", decoy_file.lower()],
            )
        )
        return created

    def mark_triggered(self, db: Session, decoy_id: str) -> None:
        row = db.query(DecoyModel).filter(DecoyModel.decoy_id == decoy_id).first()
        if row:
            row.triggered_count += 1
            db.commit()

    def list_decoys(
        self,
        db: Session,
        session_id: Optional[str] = None,
        search: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        q = db.query(DecoyModel)
        if session_id and session_id != "ALL":
            q = q.filter(DecoyModel.session_id == session_id)
        rows = q.order_by(DecoyModel.created_at.asc()).all()
        out = [self._serialize(r) for r in rows]
        if search:
            needle = search.lower()
            out = [
                d
                for d in out
                if needle
                in f"{d['decoy_id']} {d['session_id']} {d['agent_name']} {d['entity']} {d['display_value']} {d['original_text']}".lower()
            ]
        return out

    def _serialize(self, r: DecoyModel) -> Dict[str, Any]:
        return {
            "decoy_id": r.decoy_id,
            "agent_id": r.agent_id,
            "agent_name": r.agent_name,
            "session_id": r.session_id,
            "task_id": r.task_id,
            "kind": r.kind,
            "label": r.label,
            "entity": r.entity,
            "original_text": r.original_text,
            "display_value": r.display_value,
            "numeric_inr": r.numeric_inr,
            "keywords": jload(r.keywords_json, []),
            "is_synthetic": bool(r.is_synthetic),
            "triggered_count": int(r.triggered_count),
            "created_at": r.created_at,
        }
