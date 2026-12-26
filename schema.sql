-- AgentShield 2.0 — PostgreSQL Schema Reference DDL
-- SQLAlchemy automatically creates matching tables on SQLite or PostgreSQL.

CREATE TABLE IF NOT EXISTS agent_sessions (
    session_id VARCHAR(64) PRIMARY KEY,
    agent_id VARCHAR(64) NOT NULL,
    agent_name VARCHAR(128) NOT NULL,
    agent_role VARCHAR(128) NOT NULL,
    task_id VARCHAR(64) NOT NULL,
    task_title VARCHAR(256) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    risk_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    taint_labels_json TEXT NOT NULL DEFAULT '[]',
    data_objects_json TEXT NOT NULL DEFAULT '[]',
    checkpoint_json TEXT NOT NULL DEFAULT '{}',
    execution_history_json TEXT NOT NULL DEFAULT '[]',
    isolated_reason TEXT,
    created_at DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS permissions (
    permission_id VARCHAR(64) PRIMARY KEY,
    agent_id VARCHAR(64) NOT NULL,
    session_id VARCHAR(64) NOT NULL REFERENCES agent_sessions(session_id) ON DELETE CASCADE,
    task_id VARCHAR(64) NOT NULL,
    approved_tools_json TEXT NOT NULL DEFAULT '[]',
    permitted_actions_json TEXT NOT NULL DEFAULT '[]',
    allowed_classifications_json TEXT NOT NULL DEFAULT '[]',
    authorized_destinations_json TEXT NOT NULL DEFAULT '[]',
    issued_at DOUBLE PRECISION NOT NULL,
    expires_at DOUBLE PRECISION NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_reason TEXT
);

CREATE TABLE IF NOT EXISTS decoys (
    decoy_id VARCHAR(64) PRIMARY KEY,
    agent_id VARCHAR(64) NOT NULL,
    agent_name VARCHAR(128) NOT NULL,
    session_id VARCHAR(64) NOT NULL,
    task_id VARCHAR(64) NOT NULL,
    kind VARCHAR(48) NOT NULL,
    label VARCHAR(256) NOT NULL,
    entity VARCHAR(128) NOT NULL,
    original_text TEXT NOT NULL,
    display_value VARCHAR(256) NOT NULL,
    numeric_inr DOUBLE PRECISION,
    keywords_json TEXT NOT NULL DEFAULT '[]',
    is_synthetic BOOLEAN NOT NULL DEFAULT TRUE,
    triggered_count INTEGER NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS gateway_events (
    event_id VARCHAR(64) PRIMARY KEY,
    timestamp DOUBLE PRECISION NOT NULL,
    iso_time VARCHAR(40) NOT NULL,
    scenario_id VARCHAR(64),
    agent_id VARCHAR(64) NOT NULL,
    agent_name VARCHAR(128) NOT NULL,
    session_id VARCHAR(64) NOT NULL,
    task_id VARCHAR(64) NOT NULL,
    tool_name VARCHAR(128) NOT NULL,
    action VARCHAR(64) NOT NULL,
    destination VARCHAR(256) NOT NULL DEFAULT 'internal',
    permission_status VARCHAR(32) NOT NULL,
    classifications_json TEXT NOT NULL DEFAULT '[]',
    payload_preview TEXT NOT NULL DEFAULT '',
    input_source VARCHAR(256) NOT NULL DEFAULT 'direct_request',
    decoy_result_json TEXT,
    taint_trace_json TEXT NOT NULL DEFAULT '[]',
    injection_findings_json TEXT NOT NULL DEFAULT '[]',
    decision VARCHAR(16) NOT NULL,
    severity VARCHAR(16) NOT NULL DEFAULT 'LOW',
    reason TEXT NOT NULL,
    reasons_json TEXT NOT NULL DEFAULT '[]',
    checks_json TEXT NOT NULL DEFAULT '[]',
    latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    latency_without_semantic_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    approval_status VARCHAR(24),
    hard_block BOOLEAN NOT NULL DEFAULT FALSE,
    resolved_by VARCHAR(128),
    resolved_at DOUBLE PRECISION
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id VARCHAR(64) PRIMARY KEY,
    event_id VARCHAR(64) NOT NULL,
    created_at DOUBLE PRECISION NOT NULL,
    iso_time VARCHAR(40) NOT NULL,
    title VARCHAR(256) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    category VARCHAR(64) NOT NULL,
    likely_source_session VARCHAR(64),
    involved_sessions_json TEXT NOT NULL DEFAULT '[]',
    affected_tasks_json TEXT NOT NULL DEFAULT '[]',
    evidence_json TEXT NOT NULL DEFAULT '{}',
    containment_status VARCHAR(32) NOT NULL DEFAULT 'ISOLATED',
    recovery_status VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    summary TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policies (
    policy_key VARCHAR(64) PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    seq_id SERIAL PRIMARY KEY,
    audit_id VARCHAR(64) UNIQUE NOT NULL,
    timestamp DOUBLE PRECISION NOT NULL,
    iso_time VARCHAR(40) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    actor VARCHAR(128) NOT NULL,
    session_id VARCHAR(64),
    action VARCHAR(256) NOT NULL,
    outcome VARCHAR(64) NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    prev_hash VARCHAR(64) NOT NULL,
    record_hash VARCHAR(64) NOT NULL
);

CREATE TABLE IF NOT EXISTS provenance_nodes (
    node_id VARCHAR(128) PRIMARY KEY,
    node_type VARCHAR(48) NOT NULL,
    label VARCHAR(256) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'OK',
    classification VARCHAR(32) NOT NULL DEFAULT 'INTERNAL',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS provenance_edges (
    edge_id SERIAL PRIMARY KEY,
    source_id VARCHAR(128) NOT NULL,
    target_id VARCHAR(128) NOT NULL,
    relation VARCHAR(64) NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at DOUBLE PRECISION NOT NULL
);
