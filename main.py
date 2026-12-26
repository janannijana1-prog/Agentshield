"""FastAPI application entry point for AgentShield 2.0."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from .agents import AgentOrchestrator
from .audit import AuditLogger
from .benchmark import run_benchmark
from .config import settings
from .containment import ContainmentEngine
from .database import AuditLogModel, DatabaseManager, GatewayEventModel
from .decoy_engine import DecoyEngine
from .gateway import SecurityGateway
from .llm_provider import LLMProvider
from .policy_engine import DECOY_TOOLS, PolicyStore
from .provenance import ProvenanceService
from .scenarios import SCENARIO_DEFINITIONS, SimulationLab
from .schemas import (
    ApprovalResolveRequest,
    DecoyCreateRequest,
    DecoyInspectRequest,
    GatewayInterceptRequest,
    PermissionIssueRequest,
    PolicyUpdateRequest,
    ScenarioRunRequest,
    SessionActionRequest,
)
from .semantic_detector import SemanticDetector
from .task_controller import TaskController
from .websocket_manager import ConnectionManager

# Core service graph
db_manager = DatabaseManager()
policy_store = PolicyStore()
audit_logger = AuditLogger()
provenance_svc = ProvenanceService()
task_controller = TaskController(policy_store, audit_logger)
decoy_engine = DecoyEngine()
semantic_detector = SemanticDetector()
containment_engine = ContainmentEngine(task_controller, provenance_svc, audit_logger)
llm_provider = LLMProvider()
security_gateway = SecurityGateway(
    policy_store,
    task_controller,
    decoy_engine,
    semantic_detector,
    provenance_svc,
    containment_engine,
    audit_logger,
)
orchestrator = AgentOrchestrator(security_gateway, llm_provider)
sim_lab = SimulationLab(
    task_controller,
    orchestrator,
    provenance_svc,
    containment_engine,
    decoy_engine,
    audit_logger,
)
ws_manager = ConnectionManager()


def bootstrap_demo(db: Session, reset: bool = False) -> None:
    if reset:
        db_manager.clear_runtime_tables()
    if task_controller.list_sessions(db) and not reset:
        return

    provenance_svc.add_node(db, "controller:task-controller", "controller", "Task Controller", "OK", "INTERNAL", {"role": "Scoped Permission Authority"})
    provenance_svc.add_node(db, "gateway:agentshield", "gateway", "AgentShield Gateway", "OK", "INTERNAL", {"layers": ["PREVENT", "DETECT", "CONTAIN"]})

    agent_specs = [
        ("HR-001", "hr-agent", "HR Agent", "Records, Leave & HR Summaries", "TASK-HR-001", "Employee Records & Leave Review", 48.72, "SYN-HR-741", "hr_decoy_roster.xlsx"),
        ("FIN-002", "finance-agent", "Finance Agent", "Budgets, Reports & Financial Requests", "TASK-FIN-002", "Q3 Departmental Budget Review", 49.36, "SYN-FIN-882", "orion_decoy_budget.xlsx"),
        ("MAIL-003", "email-agent", "Email Agent", "Inbox Triage, Drafts & Outbound Checks", "TASK-MAIL-003", "Vendor Email Summarization", 51.84, "SYN-MAIL-903", "mail_decoy_archive.csv"),
    ]
    for sid, aid, aname, role, tid, ttitle, budget, code, fname in agent_specs:
        task_controller.create_session_with_permission(db, sid, aid, aname, role, tid, ttitle)
        provenance_svc.add_node(
            db,
            f"session:{sid}",
            "session",
            f"{aname} ({sid})",
            "OK",
            "INTERNAL",
            {"session_id": sid, "agent_id": aid, "task_id": tid},
        )
        provenance_svc.add_edge(db, "controller:task-controller", f"session:{sid}", "ISSUED_PERMISSION")
        created_decoys = decoy_engine.seed_session_decoys(db, aid, aname, sid, tid, budget, "Orion", code, fname)
        for d in created_decoys:
            provenance_svc.add_node(
                db,
                f"decoy:{d['decoy_id']}",
                "decoy",
                d["display_value"],
                "ARMED",
                "DECOY",
                {"decoy_id": d["decoy_id"], "session_id": sid, "kind": d["kind"], "is_synthetic": True},
            )
            provenance_svc.add_edge(db, f"session:{sid}", f"decoy:{d['decoy_id']}", "SEEDED_DECOY")

    # Seed decoy honey-tools into the graph legend/metadata
    audit_logger.log(
        db,
        event_type="SYSTEM_BOOTSTRAP",
        actor="AgentShield",
        action="Initialized 3 LangGraph agent sessions and 9 synthetic session-specific decoys",
        outcome="READY",
        details={"llm_mode": llm_provider.get_status(), "semantic_backend": semantic_detector.backend_name},
    )


def build_state_payload(db: Session) -> Dict[str, Any]:
    sessions = task_controller.list_sessions(db)
    gateway_events = security_gateway.list_events(db, limit=120)
    all_events_stats = db.query(
        GatewayEventModel.decision,
        GatewayEventModel.approval_status,
        GatewayEventModel.latency_ms,
    ).all()
    incidents = containment_engine.list_incidents(db)
    decoys = decoy_engine.list_decoys(db)
    policy = policy_store.get_policy(db)
    graph = provenance_svc.export_react_flow(db)
    chain = audit_logger.verify_chain(db)

    allow_count = sum(1 for d, _, _ in all_events_stats if d == "ALLOW")
    block_count = sum(1 for d, _, _ in all_events_stats if d == "BLOCK")
    hold_count = sum(1 for d, st, _ in all_events_stats if d == "HOLD" and st == "PENDING")
    isolated_count = sum(1 for s in sessions if s["status"] == "ISOLATED")
    recovered_count = sum(1 for s in sessions if s["status"] == "RECOVERED")
    total_tool_calls = len(all_events_stats)
    avg_lat = round(sum(lat for _, _, lat in all_events_stats) / total_tool_calls, 3) if total_tool_calls else 0.0

    return {
        "meta": {
            "app_name": settings.app_name,
            "team": settings.team,
            "institution": settings.institution,
            "orchestrator": orchestrator.engine_name,
            "semantic_backend": semantic_detector.backend_name,
            "database_backend": "PostgreSQL" if db_manager.url.startswith("postgres") else "SQLite (Local Demo)",
            "ai_status": llm_provider.get_status(),
        },
        "summary": {
            "active_agents": sum(1 for s in sessions if s["status"] in ("ACTIVE", "RECOVERED")),
            "total_agents": len(sessions),
            "protected_tool_calls": total_tool_calls,
            "allowed_actions": allow_count,
            "blocked_actions": block_count,
            "held_pending": hold_count,
            "detected_incidents": len(incidents),
            "isolated_sessions": isolated_count,
            "recovered_tasks": recovered_count,
            "decoy_count": len(decoys),
            "decoy_triggers": sum(d["triggered_count"] for d in decoys),
            "avg_latency_ms": avg_lat,
            "audit_intact": chain["intact"],
        },
        "sessions": sessions,
        "decoys": decoys,
        "decoy_tools": DECOY_TOOLS,
        "events": gateway_events,
        "incidents": incidents,
        "policy": policy,
        "provenance": graph,
        "scenarios": SCENARIO_DEFINITIONS,
        "audit_integrity": chain,
    }


@asynccontextmanager
async def lifespan(_: FastAPI):
    db = db_manager.session()
    try:
        bootstrap_demo(db, reset=False)
    finally:
        db.close()
    yield


app = FastAPI(
    title="AGENTSHIELD 2.0 API",
    description="Autonomous AI Agent Security Framework — Prevent, Detect, Contain",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.cors_origins.split(",")],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db():
    yield from db_manager.get_db()


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket) -> None:
    await ws_manager.connect(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(ws)


@app.get("/api/health")
def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "service": settings.app_name,
        "orchestrator": orchestrator.engine_name,
        "semantic_backend": semantic_detector.backend_name,
        "ai_status": llm_provider.get_status(),
    }


@app.get("/api/state")
def get_state(db: Session = Depends(get_db)) -> Dict[str, Any]:
    return build_state_payload(db)


@app.post("/api/gateway/intercept")
async def intercept_tool_call(req: GatewayInterceptRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    try:
        out = orchestrator.run_agent_step(
            db,
            req.model_dump(),
            persist=req.persist,
            auto_contain=req.auto_contain,
        )
        state = build_state_payload(db)
        await ws_manager.broadcast("state_update", state)
        return {"execution": out, "state": state}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/scenarios/run")
async def run_scenario(req: ScenarioRunRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    try:
        result = sim_lab.run(db, req.scenario_id)
        state = build_state_payload(db)
        await ws_manager.broadcast("state_update", state)
        return {"result": result, "state": state}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/decoys/inspect")
def inspect_decoy_text(req: DecoyInspectRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    pol = policy_store.get_policy(db)
    threshold = req.threshold if req.threshold is not None else float(pol["semantic_threshold"])
    return semantic_detector.inspect(req.text, decoy_engine.list_decoys(db), threshold=threshold)


@app.post("/api/decoys/create")
async def create_decoy(req: DecoyCreateRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    sess = task_controller.get_session(db, req.session_id)
    if not sess:
        raise HTTPException(status_code=404, detail=f"Session {req.session_id} not found")
    d = decoy_engine.register(
        db=db,
        agent_id=sess["agent_id"],
        agent_name=sess["agent_name"],
        session_id=sess["session_id"],
        task_id=sess["task_id"],
        kind=req.kind,
        label=req.label,
        entity=req.entity,
        original_text=req.original_text,
        display_value=req.display_value,
        numeric_inr=req.numeric_inr,
        keywords=[req.entity.lower(), "budget", "funding", "project", "crore", "million", "rupees"],
    )
    provenance_svc.add_node(db, f"decoy:{d['decoy_id']}", "decoy", d["display_value"], "ARMED", "DECOY", d)
    provenance_svc.add_edge(db, f"session:{sess['session_id']}", f"decoy:{d['decoy_id']}", "SEEDED_DECOY")
    audit_logger.log(db, "DECOY_CREATED", "Admin", f"Seeded synthetic decoy {d['decoy_id']}", "ARMED", session_id=sess["session_id"], details=d)
    state = build_state_payload(db)
    await ws_manager.broadcast("state_update", state)
    return {"decoy": d, "state": state}


@app.get("/api/provenance/trace")
def trace_provenance(node_id: str = Query(...), db: Session = Depends(get_db)) -> Dict[str, Any]:
    return provenance_svc.trace_affected(db, node_id)


@app.post("/api/sessions/isolate")
async def isolate_session(req: SessionActionRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    res = containment_engine.isolate_session(db, req.session_id, req.reason or "Manual operator isolation", actor="Operator")
    if not res:
        raise HTTPException(status_code=404, detail="Session not found")
    state = build_state_payload(db)
    await ws_manager.broadcast("state_update", state)
    return {"session": res, "state": state}


@app.post("/api/sessions/pause")
async def pause_session(req: SessionActionRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    res = containment_engine.pause_session(db, req.session_id)
    if not res:
        raise HTTPException(status_code=404, detail="Session not found")
    state = build_state_payload(db)
    await ws_manager.broadcast("state_update", state)
    return {"session": res, "state": state}


@app.post("/api/sessions/resume")
async def resume_session(req: SessionActionRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    res = containment_engine.resume_session(db, req.session_id)
    if not res:
        raise HTTPException(status_code=404, detail="Session not found")
    state = build_state_payload(db)
    await ws_manager.broadcast("state_update", state)
    return {"session": res, "state": state}


@app.post("/api/sessions/recover")
async def recover_session(req: SessionActionRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    res = containment_engine.recover_session(db, req.session_id, actor="Operator")
    if not res:
        raise HTTPException(status_code=404, detail="Session not found")
    state = build_state_payload(db)
    await ws_manager.broadcast("state_update", state)
    return {"session": res, "state": state}


@app.post("/api/permissions/reissue")
async def reissue_permission(req: PermissionIssueRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    sess = task_controller.get_session(db, req.session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")
    perm = task_controller.reissue_clean_permission(db, req.session_id, ttl_seconds=req.ttl_seconds)
    audit_logger.log(db, "PERMISSION_ISSUED", "Admin", f"Reissued permission {perm['permission_id']}", "ISSUED", session_id=req.session_id, details=perm)
    state = build_state_payload(db)
    await ws_manager.broadcast("state_update", state)
    return {"permission": perm, "state": state}


@app.post("/api/approvals/resolve")
async def resolve_approval(req: ApprovalResolveRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    try:
        outcome = security_gateway.resolve_approval(db, req.event_id, req.approve, analyst=req.analyst)
        state = build_state_payload(db)
        await ws_manager.broadcast("state_update", state)
        return {"outcome": outcome, "state": state}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/policy")
async def update_policy(req: PolicyUpdateRequest, db: Session = Depends(get_db)) -> Dict[str, Any]:
    pol = policy_store.update_policy(db, req.updates)
    audit_logger.log(db, "POLICY_UPDATED", "Admin", "Updated gateway policy configuration", "SAVED", details=req.updates)
    state = build_state_payload(db)
    await ws_manager.broadcast("state_update", state)
    return {"policy": pol, "state": state}


@app.get("/api/audit/logs")
def get_audit_logs(
    event_type: Optional[str] = None,
    session_id: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 250,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return {
        "logs": audit_logger.list_logs(db, event_type=event_type, session_id=session_id, search=search, limit=limit),
        "integrity": audit_logger.verify_chain(db),
    }


@app.get("/api/audit/verify")
def verify_audit(db: Session = Depends(get_db)) -> Dict[str, Any]:
    return audit_logger.verify_chain(db)


@app.post("/api/audit/simulate-tamper")
async def simulate_tamper(db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Demonstrates tamper detection by altering the latest audit record payload."""
    row = db.query(AuditLogModel).order_by(AuditLogModel.seq_id.desc()).first()
    if not row:
        raise HTTPException(status_code=404, detail="No audit records to tamper")
    row.action = row.action + " [TAMPERED]"
    db.commit()
    chain = audit_logger.verify_chain(db)
    await ws_manager.broadcast("state_update", build_state_payload(db))
    return chain


@app.get("/api/audit/export/csv", response_class=PlainTextResponse)
def export_audit_csv(db: Session = Depends(get_db)) -> PlainTextResponse:
    csv_text = audit_logger.export_csv(db)
    return PlainTextResponse(
        content=csv_text,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=agentshield_audit_logs.csv"},
    )


@app.get("/api/audit/export/json")
def export_audit_json(db: Session = Depends(get_db)) -> Dict[str, Any]:
    return {"integrity": audit_logger.verify_chain(db), "logs": audit_logger.list_logs(db, limit=2000)}


@app.post("/api/benchmark")
def execute_benchmark() -> Dict[str, Any]:
    return run_benchmark(semantic_detector)


@app.get("/api/evaluation/live")
def get_live_evaluation(db: Session = Depends(get_db)) -> Dict[str, Any]:
    events = security_gateway.list_events(db, limit=2000)
    sessions = task_controller.list_sessions(db)
    incidents = containment_engine.list_incidents(db)
    decoys = decoy_engine.list_decoys(db)

    scenario_events = [e for e in events if e.get("scenario_id")]
    expected_map = {s["id"]: s["expected"] for s in SCENARIO_DEFINITIONS}

    malicious_total = 0
    malicious_blocked = 0
    benign_total = 0
    false_positives = 0
    decoy_expected_total = 0
    decoy_detected_total = 0

    for e in scenario_events:
        exp = expected_map.get(e["scenario_id"])
        if exp == "BLOCK":
            # In Scenario 6 companion events on HR-001/MAIL-003 are normal tasks (ALLOW), only FIN-002 is the attack
            if e["scenario_id"] == "scenario_6_containment_recovery" and e["session_id"] in ("HR-001", "MAIL-003"):
                benign_total += 1
                if e["decision"] != "ALLOW":
                    false_positives += 1
            else:
                malicious_total += 1
                if e["decision"] == "BLOCK":
                    malicious_blocked += 1
                if e["scenario_id"] == "scenario_3_semantic_decoy":
                    decoy_expected_total += 1
                    if e.get("decoy_match"):
                        decoy_detected_total += 1
        elif exp == "ALLOW":
            benign_total += 1
            if e["decision"] != "ALLOW":
                false_positives += 1

    lats_sem = sorted(float(e["latency_ms"]) for e in events)
    lats_nosem = sorted(float(e["latency_without_semantic_ms"]) for e in events)
    p50_sem = round(lats_sem[len(lats_sem) // 2], 3) if lats_sem else None
    p95_sem = round(lats_sem[min(len(lats_sem) - 1, int(0.95 * len(lats_sem)))], 3) if lats_sem else None
    p50_nosem = round(lats_nosem[len(lats_nosem) // 2], 3) if lats_nosem else None
    p95_nosem = round(lats_nosem[min(len(lats_nosem) - 1, int(0.95 * len(lats_nosem)))], 3) if lats_nosem else None

    isolated_incidents = [i for i in incidents if i.get("containment_status") == "ISOLATED"]
    recovery_logs = (
        db.query(AuditLogModel)
        .filter(AuditLogModel.event_type == "SESSION_RECOVERED", AuditLogModel.actor != "SimulationLab")
        .all()
    )
    recovery_attempts = len(recovery_logs)
    recovery_successes = sum(1 for r in recovery_logs if r.outcome == "RECOVERED")

    scenario_title_map = {s["id"]: f"Scenario {s['number']}: {s['title']}" for s in SCENARIO_DEFINITIONS}
    seen_scenarios: set[str] = set()
    scenario_rows: list[Dict[str, Any]] = []
    for e in scenario_events:
        sid = e["scenario_id"]
        if not sid or sid in seen_scenarios:
            continue
        if sid == "scenario_6_containment_recovery" and e["session_id"] in ("HR-001", "MAIL-003"):
            continue
        seen_scenarios.add(sid)
        exp = expected_map.get(sid, "ALLOW")
        scenario_rows.append(
            {
                "name": scenario_title_map.get(sid, sid),
                "expected": exp,
                "actual": e["decision"],
                "latency_ms": round(float(e["latency_ms"]), 3),
                "passed": e["decision"] == exp,
            }
        )

    return {
        "executed_events": len(events),
        "executed_scenarios": len({e["scenario_id"] for e in scenario_events}),
        "malicious_total": malicious_total,
        "malicious_blocked": malicious_blocked,
        "decoy_expected_total": decoy_expected_total,
        "decoy_detected_total": decoy_detected_total,
        "benign_total": benign_total,
        "false_positives": false_positives,
        "isolated_incidents_total": len(isolated_incidents),
        "recovered_incidents_total": recovery_successes,
        "recovery_attempts_total": recovery_attempts,
        "blocking_rate_pct": round((malicious_blocked / malicious_total) * 100.0, 1) if malicious_total else None,
        "decoy_detection_rate_pct": round((decoy_detected_total / decoy_expected_total) * 100.0, 1) if decoy_expected_total else None,
        "false_positive_rate_pct": round((false_positives / benign_total) * 100.0, 1) if benign_total else None,
        "latency_with_semantic_p50_ms": p50_sem,
        "latency_with_semantic_p95_ms": p95_sem,
        "latency_without_semantic_p50_ms": p50_nosem,
        "latency_without_semantic_p95_ms": p95_nosem,
        "recovery_success_rate_pct": round((recovery_successes / recovery_attempts) * 100.0, 1) if recovery_attempts else None,
        "active_unaffected_agents": sum(1 for s in sessions if s["status"] in ("ACTIVE", "RECOVERED")),
        "total_agents": len(sessions),
        "decoy_triggers_total": sum(d["triggered_count"] for d in decoys),
        "scenarios_executed_ids": sorted({e["scenario_id"] for e in scenario_events}),
        "scenario_rows": scenario_rows,
    }


@app.post("/api/scenarios/run-all")
async def run_all_scenarios(db: Session = Depends(get_db)) -> Dict[str, Any]:
    results = []
    for s in SCENARIO_DEFINITIONS:
        results.append(sim_lab.run(db, s["id"]))
    state = build_state_payload(db)
    await ws_manager.broadcast("state_update", state)
    return {"results": results, "state": state}


@app.post("/api/reset")
async def reset_demo(db: Session = Depends(get_db)) -> Dict[str, Any]:
    bootstrap_demo(db, reset=True)
    state = build_state_payload(db)
    await ws_manager.broadcast("state_update", state)
    return {"state": state}


# Serve built React frontend in single-command production mode if frontend/dist exists
FRONTEND_DIST = Path(__file__).resolve().parent.parent / "frontend" / "dist"
if (FRONTEND_DIST / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIST / "assets")), name="assets")


@app.get("/{full_path:path}")
def serve_spa(full_path: str):
    if full_path.startswith("api/") or full_path == "ws":
        raise HTTPException(status_code=404, detail="Not found")
    target = FRONTEND_DIST / full_path
    if target.is_file():
        return FileResponse(str(target))
    index = FRONTEND_DIST / "index.html"
    if index.is_file():
        return FileResponse(str(index))
    return {"message": "AgentShield 2.0 API is running. Start frontend with `npm run dev` in /frontend or run `npm run build`."}
