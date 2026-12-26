export interface Permission {
  permission_id: string;
  agent_id: string;
  session_id: string;
  task_id: string;
  approved_tools: string[];
  permitted_actions: string[];
  allowed_classifications: string[];
  authorized_destinations: string[];
  issued_at: number;
  expires_at: number;
  seconds_remaining: number;
  expired: boolean;
  revoked: boolean;
  revoked_reason?: string | null;
}

export interface AgentSession {
  session_id: string;
  agent_id: string;
  agent_name: string;
  agent_role: string;
  task_id: string;
  task_title: string;
  status: string;
  risk_score: number;
  taint_labels: string[];
  data_objects: Record<string, unknown>[];
  checkpoint: Record<string, unknown>;
  execution_history: {
    event_id: string;
    iso_time: string;
    tool_name: string;
    destination: string;
    decision: string;
    reason: string;
  }[];
  isolated_reason?: string | null;
  permission?: Permission | null;
}

export interface DecoyItem {
  decoy_id: string;
  agent_id: string;
  agent_name: string;
  session_id: string;
  task_id: string;
  kind: string;
  label: string;
  entity: string;
  original_text: string;
  display_value: string;
  numeric_inr?: number | null;
  is_synthetic: boolean;
  triggered_count: number;
}

export interface DecoyMatch {
  decoy_id: string;
  session_id: string;
  agent_id: string;
  agent_name: string;
  original_decoy: string;
  display_value: string;
  detected_message: string;
  numeric_match: boolean;
  numeric_score: number;
  matched_amount?: { raw: string; value: number; unit: string; normalized_inr: number } | null;
  entity?: string;
  entity_match?: boolean;
  semantic_similarity: number;
  heuristic_score?: number;
  confidence_score: number;
  channel: string;
  reasons: string[];
}

export interface GatewayEvent {
  event_id: string;
  iso_time: string;
  scenario_id?: string | null;
  agent_id: string;
  agent_name: string;
  session_id: string;
  task_id: string;
  tool_name: string;
  action: string;
  destination: string;
  permission_status: string;
  classifications: string[];
  payload_preview: string;
  input_source: string;
  decoy_match?: DecoyMatch | null;
  decoy_tool?: { tool_name: string; decoy_id: string; description: string } | null;
  injection_findings: { pattern: string; severity: string; snippet: string }[];
  decision: "ALLOW" | "BLOCK" | "HOLD";
  severity: string;
  reason: string;
  reasons: string[];
  checks: { step: string; status: string; detail: string }[];
  latency_ms: number;
  latency_without_semantic_ms: number;
  approval_status?: string | null;
  hard_block: boolean;
  resolved_by?: string | null;
}

export interface Incident {
  incident_id: string;
  event_id: string;
  iso_time: string;
  title: string;
  severity: string;
  category: string;
  likely_source_session?: string | null;
  involved_sessions: string[];
  affected_tasks: string[];
  evidence: Record<string, unknown>;
  containment_status: string;
  recovery_status: string;
  summary: string;
}

export interface ScenarioDef {
  id: string;
  number: number;
  title: string;
  expected: string;
  category: string;
  session_id: string;
  description: string;
  unprotected_outcome: string;
  protected_outcome: string;
}

export interface ProvenancePayload {
  nodes: {
    id: string;
    type: string;
    position: { x: number; y: number };
    data: {
      label: string;
      node_type: string;
      status: string;
      classification: string;
      metadata: Record<string, unknown>;
      created_at: number;
      is_affected: boolean;
    };
  }[];
  edges: {
    id: string;
    source: string;
    target: string;
    label: string;
    animated: boolean;
    data: { relation: string; is_affected: boolean };
  }[];
  stats: {
    node_count: number;
    edge_count: number;
    affected_count: number;
    has_cycle: boolean;
  };
}

export interface LiveEvaluation {
  executed_events: number;
  executed_scenarios: number;
  malicious_total: number;
  malicious_blocked: number;
  decoy_expected_total: number;
  decoy_detected_total: number;
  benign_total: number;
  false_positives: number;
  isolated_incidents_total: number;
  recovered_incidents_total: number;
  recovery_attempts_total: number;
  blocking_rate_pct: number | null;
  decoy_detection_rate_pct: number | null;
  false_positive_rate_pct: number | null;
  latency_with_semantic_p50_ms: number | null;
  latency_with_semantic_p95_ms: number | null;
  latency_without_semantic_p50_ms: number | null;
  latency_without_semantic_p95_ms: number | null;
  recovery_success_rate_pct: number | null;
  active_unaffected_agents: number;
  total_agents: number;
  decoy_triggers_total: number;
  scenarios_executed_ids: string[];
  scenario_rows: {
    name: string;
    expected: string;
    actual: string;
    latency_ms: number;
    passed: boolean;
  }[];
}

export interface ScenarioRunResult {
  scenario: ScenarioDef;
  input_received?: {
    source: string;
    classification: string;
    content: string;
  };
  requested_action: {
    session_id: string;
    agent_name: string;
    tool_name: string;
    action: string;
    destination: string;
    input_source: string;
    payload_preview: string;
  };
  detected_threat: string;
  security_decision: "ALLOW" | "BLOCK" | "HOLD";
  reason_for_blocking: string;
  containment_result: string;
  unprotected: {
    mode: string;
    decision: string;
    data_exposed: boolean;
    requested_action: string;
    detected_threat: string;
    reason: string;
    containment_result: string;
    detail: string;
    sandbox_output?: Record<string, unknown>;
  };
  protected: {
    orchestrator: string;
    steps: { stage: string; status: string; detail: string }[];
    result: GatewayEvent & { tool_output?: Record<string, unknown> | null };
  };
  companion_events: GatewayEvent[];
  sessions_after: Record<string, string>;
  passed: boolean;
}

export interface AppState {
  meta: {
    app_name: string;
    team: string;
    institution: string;
    orchestrator: string;
    semantic_backend: string;
    database_backend: string;
    ai_status: { mode: string; live: boolean; label: string; model: string };
  };
  summary: {
    active_agents: number;
    total_agents: number;
    protected_tool_calls: number;
    allowed_actions: number;
    blocked_actions: number;
    held_pending: number;
    detected_incidents: number;
    isolated_sessions: number;
    recovered_tasks: number;
    decoy_count: number;
    decoy_triggers: number;
    avg_latency_ms: number;
    audit_intact: boolean;
  };
  sessions: AgentSession[];
  decoys: DecoyItem[];
  decoy_tools: Record<string, { decoy_id: string; description: string }>;
  events: GatewayEvent[];
  incidents: Incident[];
  policy: Record<string, unknown>;
  provenance: ProvenancePayload;
  scenarios: ScenarioDef[];
  audit_integrity: {
    intact: boolean;
    total_records: number;
    head_hash: string;
    broken_records: { seq_id: number; audit_id: string; reason: string }[];
  };
}
