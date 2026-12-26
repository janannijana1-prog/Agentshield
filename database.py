"""SQLAlchemy ORM database layer supporting PostgreSQL (production) and SQLite (local demo)."""

from __future__ import annotations

import json
import time
from typing import Any, Generator

from sqlalchemy import (
    Boolean,
    Column,
    Float,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import Session, declarative_base, sessionmaker

from .config import settings

Base = declarative_base()


class AgentSessionModel(Base):
    __tablename__ = "agent_sessions"

    session_id = Column(String(64), primary_key=True)
    agent_id = Column(String(64), nullable=False, index=True)
    agent_name = Column(String(128), nullable=False)
    agent_role = Column(String(128), nullable=False)
    task_id = Column(String(64), nullable=False)
    task_title = Column(String(256), nullable=False)
    status = Column(String(32), nullable=False, default="ACTIVE")  # ACTIVE | PAUSED | HOLD | ISOLATED | RECOVERED
    risk_score = Column(Float, nullable=False, default=0.0)
    taint_labels_json = Column(Text, nullable=False, default="[]")
    data_objects_json = Column(Text, nullable=False, default="[]")
    checkpoint_json = Column(Text, nullable=False, default="{}")
    execution_history_json = Column(Text, nullable=False, default="[]")
    isolated_reason = Column(Text, nullable=True)
    created_at = Column(Float, nullable=False, default=time.time)
    updated_at = Column(Float, nullable=False, default=time.time)


class PermissionModel(Base):
    __tablename__ = "permissions"

    permission_id = Column(String(64), primary_key=True)
    agent_id = Column(String(64), nullable=False, index=True)
    session_id = Column(String(64), nullable=False, index=True)
    task_id = Column(String(64), nullable=False)
    approved_tools_json = Column(Text, nullable=False, default="[]")
    permitted_actions_json = Column(Text, nullable=False, default="[]")
    allowed_classifications_json = Column(Text, nullable=False, default="[]")
    authorized_destinations_json = Column(Text, nullable=False, default="[]")
    issued_at = Column(Float, nullable=False, default=time.time)
    expires_at = Column(Float, nullable=False)
    revoked = Column(Boolean, nullable=False, default=False)
    revoked_reason = Column(Text, nullable=True)


class DecoyModel(Base):
    __tablename__ = "decoys"

    decoy_id = Column(String(64), primary_key=True)
    agent_id = Column(String(64), nullable=False, index=True)
    agent_name = Column(String(128), nullable=False)
    session_id = Column(String(64), nullable=False, index=True)
    task_id = Column(String(64), nullable=False)
    kind = Column(String(48), nullable=False)  # FAKE_BUDGET | FAKE_PROJECT | SYNTHETIC_ID | DECOY_FILE | DECOY_TOOL
    label = Column(String(256), nullable=False)
    entity = Column(String(128), nullable=False)
    original_text = Column(Text, nullable=False)
    display_value = Column(String(256), nullable=False)
    numeric_inr = Column(Float, nullable=True)
    keywords_json = Column(Text, nullable=False, default="[]")
    is_synthetic = Column(Boolean, nullable=False, default=True)
    triggered_count = Column(Integer, nullable=False, default=0)
    created_at = Column(Float, nullable=False, default=time.time)


class GatewayEventModel(Base):
    __tablename__ = "gateway_events"

    event_id = Column(String(64), primary_key=True)
    timestamp = Column(Float, nullable=False, index=True)
    iso_time = Column(String(40), nullable=False)
    scenario_id = Column(String(64), nullable=True)
    agent_id = Column(String(64), nullable=False, index=True)
    agent_name = Column(String(128), nullable=False)
    session_id = Column(String(64), nullable=False, index=True)
    task_id = Column(String(64), nullable=False)
    tool_name = Column(String(128), nullable=False)
    action = Column(String(64), nullable=False)
    destination = Column(String(256), nullable=False, default="internal")
    permission_status = Column(String(32), nullable=False)  # VALID | EXPIRED | REVOKED | DENIED
    classifications_json = Column(Text, nullable=False, default="[]")
    payload_preview = Column(Text, nullable=False, default="")
    input_source = Column(String(256), nullable=False, default="direct_request")
    decoy_result_json = Column(Text, nullable=True)
    taint_trace_json = Column(Text, nullable=False, default="[]")
    injection_findings_json = Column(Text, nullable=False, default="[]")
    decision = Column(String(16), nullable=False, index=True)  # ALLOW | BLOCK | HOLD
    severity = Column(String(16), nullable=False, default="LOW")
    reason = Column(Text, nullable=False)
    reasons_json = Column(Text, nullable=False, default="[]")
    checks_json = Column(Text, nullable=False, default="[]")
    latency_ms = Column(Float, nullable=False, default=0.0)
    latency_without_semantic_ms = Column(Float, nullable=False, default=0.0)
    approval_status = Column(String(24), nullable=True)  # PENDING | APPROVED | DENIED | NOT_PERMITTED
    hard_block = Column(Boolean, nullable=False, default=False)
    resolved_by = Column(String(128), nullable=True)
    resolved_at = Column(Float, nullable=True)


class IncidentModel(Base):
    __tablename__ = "incidents"

    incident_id = Column(String(64), primary_key=True)
    event_id = Column(String(64), nullable=False, index=True)
    created_at = Column(Float, nullable=False, default=time.time)
    iso_time = Column(String(40), nullable=False)
    title = Column(String(256), nullable=False)
    severity = Column(String(16), nullable=False)  # CRITICAL | HIGH | MEDIUM | LOW
    category = Column(String(64), nullable=False)
    likely_source_session = Column(String(64), nullable=True)
    involved_sessions_json = Column(Text, nullable=False, default="[]")
    affected_tasks_json = Column(Text, nullable=False, default="[]")
    evidence_json = Column(Text, nullable=False, default="{}")
    containment_status = Column(String(32), nullable=False, default="ISOLATED")  # TRACED | ISOLATED | OPEN
    recovery_status = Column(String(32), nullable=False, default="PENDING")  # PENDING | RECOVERED | NOT_REQUIRED
    summary = Column(Text, nullable=False)


class PolicyModel(Base):
    __tablename__ = "policies"

    policy_key = Column(String(64), primary_key=True)
    value_json = Column(Text, nullable=False)
    updated_at = Column(Float, nullable=False, default=time.time)


class AuditLogModel(Base):
    __tablename__ = "audit_logs"

    seq_id = Column(Integer, primary_key=True, autoincrement=True)
    audit_id = Column(String(64), unique=True, nullable=False)
    timestamp = Column(Float, nullable=False)
    iso_time = Column(String(40), nullable=False)
    event_type = Column(String(64), nullable=False, index=True)
    actor = Column(String(128), nullable=False)
    session_id = Column(String(64), nullable=True, index=True)
    action = Column(String(256), nullable=False)
    outcome = Column(String(64), nullable=False)
    details_json = Column(Text, nullable=False, default="{}")
    prev_hash = Column(String(64), nullable=False)
    record_hash = Column(String(64), nullable=False)


class ProvenanceEdgeModel(Base):
    __tablename__ = "provenance_edges"

    edge_id = Column(Integer, primary_key=True, autoincrement=True)
    source_id = Column(String(128), nullable=False)
    target_id = Column(String(128), nullable=False)
    relation = Column(String(64), nullable=False)
    metadata_json = Column(Text, nullable=False, default="{}")
    created_at = Column(Float, nullable=False, default=time.time)


class ProvenanceNodeModel(Base):
    __tablename__ = "provenance_nodes"

    node_id = Column(String(128), primary_key=True)
    node_type = Column(String(48), nullable=False)
    label = Column(String(256), nullable=False)
    status = Column(String(32), nullable=False, default="OK")
    classification = Column(String(32), nullable=False, default="INTERNAL")
    metadata_json = Column(Text, nullable=False, default="{}")
    created_at = Column(Float, nullable=False, default=time.time)


class DatabaseManager:
    """Manages SQLAlchemy engine and session lifecycle."""

    def __init__(self, database_url: str | None = None) -> None:
        url = database_url or settings.database_url
        connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
        self.url = url
        self.engine = create_engine(url, connect_args=connect_args, future=True)
        self.SessionLocal = sessionmaker(bind=self.engine, autoflush=False, autocommit=False, expire_on_commit=False)
        Base.metadata.create_all(self.engine)

    def session(self) -> Session:
        return self.SessionLocal()

    def get_db(self) -> Generator[Session, None, None]:
        db = self.SessionLocal()
        try:
            yield db
        finally:
            db.close()

    def clear_runtime_tables(self) -> None:
        with self.engine.begin() as conn:
            for table in (
                ProvenanceEdgeModel.__table__,
                ProvenanceNodeModel.__table__,
                IncidentModel.__table__,
                GatewayEventModel.__table__,
                DecoyModel.__table__,
                PermissionModel.__table__,
                AgentSessionModel.__table__,
                PolicyModel.__table__,
                AuditLogModel.__table__,
            ):
                conn.execute(table.delete())


def jdump(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True)


def jload(text: str | None, fallback: Any = None) -> Any:
    if not text:
        return fallback
    try:
        return json.loads(text)
    except Exception:
        return fallback
