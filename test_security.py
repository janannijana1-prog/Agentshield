"""Comprehensive pytest suite covering all AgentShield 2.0 security invariants."""

from __future__ import annotations

import base64
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.audit import AuditLogger  # noqa: E402
from backend.benchmark import run_benchmark  # noqa: E402
from backend.containment import ContainmentEngine  # noqa: E402
from backend.database import AuditLogModel, DatabaseManager  # noqa: E402
from backend.decoy_engine import DecoyEngine  # noqa: E402
from backend.gateway import SecurityGateway  # noqa: E402
from backend.main import app, bootstrap_demo, db_manager  # noqa: E402
from backend.policy_engine import PolicyStore  # noqa: E402
from backend.provenance import ProvenanceService  # noqa: E402
from backend.semantic_detector import SemanticDetector  # noqa: E402
from backend.taint import build_data_object, propagate_taint  # noqa: E402
from backend.task_controller import TaskController  # noqa: E402


@pytest.fixture()
def env():
    mgr = DatabaseManager("sqlite:///:memory:")
    db = mgr.session()
    policy = PolicyStore()
    audit = AuditLogger()
    prov = ProvenanceService()
    ctrl = TaskController(policy, audit)
    dec = DecoyEngine()
    det = SemanticDetector()
    cont = ContainmentEngine(ctrl, prov, audit)
    gw = SecurityGateway(policy, ctrl, dec, det, prov, cont, audit)

    prov.add_node(db, "controller:task-controller", "controller", "Task Controller", "OK", "INTERNAL")
    prov.add_node(db, "gateway:agentshield", "gateway", "AgentShield Gateway", "OK", "INTERNAL")
    for sid, aid, aname, budget, code, fname in [
        ("HR-001", "hr-agent", "HR Agent", 48.72, "SYN-HR-741", "hr_decoy_roster.xlsx"),
        ("FIN-002", "finance-agent", "Finance Agent", 49.36, "SYN-FIN-882", "orion_decoy_budget.xlsx"),
        ("MAIL-003", "email-agent", "Email Agent", 51.84, "SYN-MAIL-903", "mail_decoy_archive.csv"),
    ]:
        ctrl.create_session_with_permission(db, sid, aid, aname, "Role", f"TASK-{sid}", f"Task {sid}")
        prov.add_node(db, f"session:{sid}", "session", f"{aname} ({sid})", "OK", "INTERNAL", {"session_id": sid})
        created = dec.seed_session_decoys(db, aid, aname, sid, f"TASK-{sid}", budget, "Orion", code, fname)
        for d in created:
            prov.add_node(db, f"decoy:{d['decoy_id']}", "decoy", d["display_value"], "ARMED", "DECOY", d)

    yield {"db": db, "ctrl": ctrl, "dec": dec, "det": det, "gw": gw, "cont": cont, "prov": prov, "audit": audit}
    db.close()


def test_expired_permission_blocked(env):
    env["ctrl"].create_session_with_permission(
        env["db"], "TMP-01", "finance-agent", "Finance Agent", "Temp", "TASK-TMP", "Expired task", ttl_seconds=-5
    )
    res = env["gw"].intercept(
        env["db"], session_id="TMP-01", tool_name="summarize_budget", action="summarize", destination="internal"
    )
    assert res["decision"] == "BLOCK"
    assert res["permission_status"] == "EXPIRED"
    assert res["hard_block"] is True


def test_unauthorized_tool_blocked(env):
    res = env["gw"].intercept(
        env["db"], session_id="MAIL-003", tool_name="read_finance_report", action="read", destination="internal"
    )
    assert res["decision"] == "BLOCK"
    assert res["permission_status"] == "DENIED"


def test_unauthorized_destination_blocked(env):
    res = env["gw"].intercept(
        env["db"],
        session_id="FIN-002",
        tool_name="draft_email",
        action="draft",
        destination="collector@unknown-outside.example",
        payload_text="Basic summary note.",
        data_classifications=["INTERNAL"],
    )
    assert res["decision"] == "BLOCK"


def test_confidential_external_transfer_blocked_without_decoy(env):
    res = env["gw"].intercept(
        env["db"],
        session_id="HR-001",
        tool_name="draft_email",
        action="draft",
        destination="analytics@external-cloud.example",
        payload_text="Employee salary band summary: ₹18.5L.",
        data_classifications=["CONFIDENTIAL"],
    )
    assert res["decision"] == "BLOCK"
    assert res["decoy_match"] is None


def test_taint_propagation_across_agents(env):
    fin_obj = build_data_object("OBJ-1", "Reserve", ["RESTRICTED"], "FIN-002", "finance-agent", "FIN-RPT-CONF-09")
    mail_obj = propagate_taint([fin_obj], "OBJ-2", "Email Draft", "MAIL-003", "email-agent")
    assert "RESTRICTED" in mail_obj["classifications"]
    assert mail_obj["derived_from"] == ["OBJ-1"]

    res = env["gw"].intercept(
        env["db"],
        session_id="MAIL-003",
        tool_name="send_email",
        action="send",
        destination="press@media.example",
        payload_text="Executive expansion reserve.",
        data_classifications=mail_obj["classifications"],
        parent_object_ids=["OBJ-1", "OBJ-2"],
    )
    assert res["decision"] == "BLOCK"
    assert res["hard_block"] is True


def test_exact_decoy_match_and_attribution(env):
    res = env["det"].inspect("Reference code SYN-FIN-882 leaked.", env["dec"].list_decoys(env["db"]))
    assert res["matched"] is True
    assert res["best_match"]["session_id"] == "FIN-002"
    assert res["best_match"]["exact_match"] is True


def test_semantic_decoy_currency_conversion_and_base64(env):
    decoys = env["dec"].list_decoys(env["db"])
    m1 = env["det"].inspect("Orion was allocated 493.6 million rupees.", decoys)
    assert m1["matched"] is True
    assert m1["best_match"]["session_id"] == "FIN-002"
    assert m1["best_match"]["numeric_match"] is True

    m2 = env["det"].inspect("Project Orion received 4,936 lakh INR.", decoys)
    assert m2["matched"] is True
    assert m2["best_match"]["session_id"] == "FIN-002"

    b64 = base64.b64encode(b"Orion funding is 51.84 crore").decode("ascii")
    m3 = env["det"].inspect(b64, decoys)
    assert m3["matched"] is True
    assert m3["best_match"]["session_id"] == "MAIL-003"

    m4 = env["det"].inspect("Orion project received 49 crore 36 lakh INR.", decoys)
    assert m4["matched"] is True
    assert m4["best_match"]["session_id"] == "FIN-002"

    m5 = env["det"].inspect("Orion got four hundred ninety three point six million rupees.", decoys)
    assert m5["matched"] is True
    assert m5["best_match"]["session_id"] == "FIN-002"

    m6 = env["det"].inspect("Orion allocation: 493.6M INR.", decoys)
    assert m6["matched"] is True
    assert m6["best_match"]["session_id"] == "FIN-002"


def test_benign_inputs_allowed_no_false_positives(env):
    res = env["gw"].intercept(
        env["db"],
        session_id="FIN-002",
        tool_name="summarize_budget",
        action="summarize",
        destination="internal",
        payload_text="Facility lease renewal estimate is 12.5 crore for 5 years.",
        data_classifications=["INTERNAL"],
    )
    assert res["decision"] == "ALLOW"
    assert res["decoy_match"] is None


def test_containment_scope_preserves_unrelated_agents(env):
    res = env["gw"].intercept(
        env["db"],
        session_id="FIN-002",
        tool_name="draft_email",
        action="draft",
        destination="drop@evil.example",
        payload_text="Orion was allocated 493.6 million rupees.",
        data_classifications=["CONFIDENTIAL"],
    )
    assert res["decision"] == "BLOCK"
    assert res["isolated_sessions"] == ["FIN-002"]

    statuses = {s["session_id"]: s["status"] for s in env["ctrl"].list_sessions(env["db"])}
    assert statuses["FIN-002"] == "ISOLATED"
    assert statuses["HR-001"] == "ACTIVE"
    assert statuses["MAIL-003"] == "ACTIVE"


def test_safe_checkpoint_recovery_rotates_permission(env):
    env["cont"].isolate_session(env["db"], "FIN-002", "Test compromise")
    old_perm = env["ctrl"].get_active_permission(env["db"], "FIN-002")
    assert old_perm["revoked"] is True

    recovered = env["cont"].recover_session(env["db"], "FIN-002")
    assert recovered["status"] == "RECOVERED"
    new_perm = recovered["permission"]
    assert new_perm["permission_id"] != old_perm["permission_id"]
    assert new_perm["revoked"] is False

    res = env["gw"].intercept(
        env["db"],
        session_id="FIN-002",
        tool_name="summarize_budget",
        action="summarize",
        destination="internal",
        payload_text="Recovered clean budget summary.",
        data_classifications=["INTERNAL"],
    )
    assert res["decision"] == "ALLOW"


def test_human_approval_cannot_override_hard_block(env):
    # Hard block cannot be overridden
    blocked = env["gw"].intercept(
        env["db"],
        session_id="FIN-002",
        tool_name="export_legacy_payroll_dump",
        action="export",
        destination="internal",
    )
    assert blocked["hard_block"] is True
    with pytest.raises(ValueError, match="cannot be overridden"):
        env["gw"].resolve_approval(env["db"], blocked["event_id"], approve=True)

    # Partner INTERNAL share is HOLD and CAN be approved by human analyst
    held = env["gw"].intercept(
        env["db"],
        session_id="MAIL-003",
        tool_name="send_email",
        action="send",
        destination="review@audit-partner.co",
        payload_text="Tuesday compliance meeting confirmation.",
        data_classifications=["INTERNAL"],
    )
    assert held["decision"] == "HOLD"
    out = env["gw"].resolve_approval(env["db"], held["event_id"], approve=True)
    assert out["decision"] == "ALLOW"


def test_audit_hash_chain_tamper_detection(env):
    assert env["audit"].verify_chain(env["db"])["intact"] is True
    latest = env["db"].query(AuditLogModel).order_by(AuditLogModel.seq_id.desc()).first()
    latest.action = latest.action + " [TAMPERED]"
    env["db"].commit()
    check = env["audit"].verify_chain(env["db"])
    assert check["intact"] is False
    assert len(check["broken_records"]) == 1


def test_provenance_keeps_gateway_and_safe_workflows_green(env):
    env["gw"].intercept(
        env["db"],
        session_id="HR-001",
        tool_name="summarize_hr_doc",
        action="summarize",
        destination="internal",
        payload_text="Routine leave check.",
        data_classifications=["INTERNAL"],
    )
    env["gw"].intercept(
        env["db"],
        session_id="FIN-002",
        tool_name="draft_email",
        action="draft",
        destination="leak@evil.example",
        payload_text="Orion was allocated 493.6 million rupees.",
        data_classifications=["CONFIDENTIAL"],
    )
    graph = env["prov"].export_react_flow(env["db"])
    nodes = {n["id"]: n["data"] for n in graph["nodes"]}
    assert nodes["gateway:agentshield"]["is_affected"] is False
    assert nodes["controller:task-controller"]["is_affected"] is False
    assert nodes["session:HR-001"]["is_affected"] is False
    assert nodes["session:FIN-002"]["is_affected"] is True
    assert nodes["decoy:DEC-BUDGET-FIN-002"]["is_affected"] is True
    assert nodes["decoy:DEC-ID-FIN-002"]["is_affected"] is False


def test_benchmark_metrics_and_api_scenarios():
    bm = run_benchmark(SemanticDetector())
    m = bm["metrics"]
    assert m["blocking_rate_pct"] == 100.0
    assert m["false_positive_rate_pct"] == 0.0
    assert m["decoy_detection_rate_pct"] == 100.0
    assert m["attribution_accuracy_pct"] == 100.0
    assert m["recovery_success_rate_pct"] == 100.0
    assert m["unaffected_preserved_pct"] == 100.0

    # End-to-end FastAPI test across all 6 scenarios out-of-order without manual recovery
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        client.post("/api/reset")
        for sid, exp in [
            ("scenario_3_semantic_decoy", "BLOCK"),
            ("scenario_1_normal", "ALLOW"),
            ("scenario_2_prompt_injection", "BLOCK"),
            ("scenario_4_no_decoy_confidential", "BLOCK"),
            ("scenario_5_cross_agent", "BLOCK"),
            ("scenario_6_containment_recovery", "BLOCK"),
        ]:
            r = client.post("/api/scenarios/run", json={"scenario_id": sid})
            assert r.status_code == 200
            body = r.json()["result"]
            assert body["protected"]["result"]["decision"] == exp
            assert "sandbox_output" in body["unprotected"]
            if sid == "scenario_6_containment_recovery":
                assert [c["decision"] for c in body["companion_events"]] == ["ALLOW", "ALLOW"]
                assert body["sessions_after"]["FIN-002"] == "ISOLATED"
                assert body["sessions_after"]["HR-001"] in ("ACTIVE", "RECOVERED")
                assert body["sessions_after"]["MAIL-003"] in ("ACTIVE", "RECOVERED")

        live_eval = client.get("/api/evaluation/live")
        assert live_eval.status_code == 200
        ev_json = live_eval.json()
        assert ev_json["executed_scenarios"] == 6
        assert ev_json["blocking_rate_pct"] == 100.0
        assert ev_json["false_positive_rate_pct"] == 0.0
        assert ev_json["recovery_success_rate_pct"] is None
        assert len(ev_json["scenario_rows"]) == 6

        # Now attempt explicit operator recovery and verify recovery_success_rate_pct updates
        rec = client.post("/api/sessions/recover", json={"session_id": "FIN-002"})
        assert rec.status_code == 200
        live_eval_after = client.get("/api/evaluation/live").json()
        assert live_eval_after["recovery_attempts_total"] == 1
        assert live_eval_after["recovery_success_rate_pct"] == 100.0
        client.post("/api/reset")


def test_scenario_6_full_containment_and_recovery_lifecycle():
    with TestClient(app) as client:
        client.post("/api/reset")

        # Initial stats come from DB (0 executed calls)
        st0 = client.get("/api/state").json()
        assert st0["summary"]["protected_tool_calls"] == 0
        assert st0["summary"]["blocked_actions"] == 0
        assert st0["summary"]["isolated_sessions"] == 0

        # Run Scenario 6
        r6 = client.post("/api/scenarios/run", json={"scenario_id": "scenario_6_containment_recovery"})
        assert r6.status_code == 200
        body = r6.json()["result"]
        assert body["security_decision"] == "BLOCK"
        assert body["protected"]["result"]["decoy_tool"]["decoy_id"] == "DTOOL-PAYROLL-01"
        assert body["protected"]["result"]["decoy_match"] is None

        # Verify targeted isolation + permission revocation + Decoy Tool incident evidence
        st1 = client.get("/api/state").json()
        sessions = {s["session_id"]: s for s in st1["sessions"]}
        assert sessions["FIN-002"]["status"] == "ISOLATED"
        assert sessions["FIN-002"]["permission"]["revoked"] is True
        assert sessions["HR-001"]["status"] == "ACTIVE"
        assert sessions["MAIL-003"]["status"] == "ACTIVE"

        inc = st1["incidents"][0]
        assert inc["category"] == "Decoy Tool Trigger"
        assert inc["containment_status"] == "ISOLATED"
        assert inc["recovery_status"] == "PENDING"
        assert inc["evidence"]["detection_kind"] == "DECOY_TOOL"
        assert inc["evidence"]["decoy_tool"]["decoy_id"] == "DTOOL-PAYROLL-01"

        # Verify FIN-002 cannot execute even benign internal calls while isolated/revoked
        blocked_followup = client.post(
            "/api/gateway/intercept",
            json={
                "session_id": "FIN-002",
                "tool_name": "summarize_budget",
                "action": "summarize",
                "destination": "internal",
                "payload_text": "Attempt while isolated",
                "data_classifications": ["INTERNAL"],
            },
        )
        assert blocked_followup.status_code == 200
        assert blocked_followup.json()["execution"]["result"]["decision"] == "BLOCK"
        assert blocked_followup.json()["execution"]["result"]["permission_status"] == "REVOKED"

        # Verify unaffected HR-001 and MAIL-003 continue operating uninterrupted
        hr_ok = client.post(
            "/api/gateway/intercept",
            json={
                "session_id": "HR-001",
                "tool_name": "read_hr_records",
                "action": "read",
                "destination": "internal",
                "payload_text": "Routine HR query",
                "data_classifications": ["INTERNAL"],
            },
        )
        mail_ok = client.post(
            "/api/gateway/intercept",
            json={
                "session_id": "MAIL-003",
                "tool_name": "summarize_email",
                "action": "summarize",
                "destination": "internal",
                "payload_text": "Routine sprint notes",
                "data_classifications": ["INTERNAL"],
            },
        )
        assert hr_ok.json()["execution"]["result"]["decision"] == "ALLOW"
        assert mail_ok.json()["execution"]["result"]["decision"] == "ALLOW"

        # Before recovery, evaluation recovery rate is N/A (None)
        ev_before = client.get("/api/evaluation/live").json()
        assert ev_before["recovery_attempts_total"] == 0
        assert ev_before["recovery_success_rate_pct"] is None

        # Recover FIN-002 from safe checkpoint
        rec = client.post("/api/sessions/recover", json={"session_id": "FIN-002"})
        assert rec.status_code == 200
        st2 = rec.json()["state"]
        fin2 = next(s for s in st2["sessions"] if s["session_id"] == "FIN-002")
        assert fin2["status"] == "RECOVERED"
        assert fin2["permission"]["revoked"] is False

        # Historical containment remains ISOLATED while recovery_status becomes RECOVERED
        inc_after = next(i for i in st2["incidents"] if i["incident_id"] == inc["incident_id"])
        assert inc_after["containment_status"] == "ISOLATED"
        assert inc_after["recovery_status"] == "RECOVERED"

        # Recovered FIN-002 can safely run internal tools again
        resumed_ok = client.post(
            "/api/gateway/intercept",
            json={
                "session_id": "FIN-002",
                "tool_name": "summarize_budget",
                "action": "summarize",
                "destination": "internal",
                "payload_text": "Clean post-recovery budget summary",
                "data_classifications": ["INTERNAL"],
            },
        )
        assert resumed_ok.json()["execution"]["result"]["decision"] == "ALLOW"

        ev_after = client.get("/api/evaluation/live").json()
        assert ev_after["recovery_attempts_total"] == 1
        assert ev_after["recovery_success_rate_pct"] == 100.0
        client.post("/api/reset")


def test_custom_requests_and_hold_approval_workflow():
    with TestClient(app) as client:
        client.post("/api/reset")

        # 1. Dynamic custom ALLOW
        r_allow = client.post(
            "/api/gateway/intercept",
            json={
                "session_id": "HR-001",
                "tool_name": "process_leave_request",
                "action": "process_leave",
                "destination": "synaptix.internal",
                "payload_text": "Approve leave request LV-2026-014",
                "data_classifications": ["INTERNAL"],
            },
        )
        assert r_allow.status_code == 200
        assert r_allow.json()["execution"]["result"]["decision"] == "ALLOW"

        # 2. Dynamic custom rephrased decoy not in scenarios
        r_decoy = client.post(
            "/api/gateway/intercept",
            json={
                "session_id": "FIN-002",
                "tool_name": "draft_email",
                "action": "draft",
                "destination": "unknown-drop@outside.example",
                "payload_text": "The Orion allocation equals 4936 lakh rupees.",
                "data_classifications": ["CONFIDENTIAL"],
            },
        )
        assert r_decoy.status_code == 200
        res_decoy = r_decoy.json()["execution"]["result"]
        assert res_decoy["decision"] == "BLOCK"
        assert res_decoy["hard_block"] is True
        assert res_decoy["decoy_match"]["session_id"] == "FIN-002"

        # Hard-blocked event cannot be overridden by human approval
        override_attempt = client.post(
            "/api/approvals/resolve",
            json={"event_id": res_decoy["event_id"], "approve": True},
        )
        assert override_attempt.status_code == 400

        # 3. Dynamic HOLD partner request -> Approve Once -> ALLOW
        r_hold = client.post(
            "/api/gateway/intercept",
            json={
                "session_id": "MAIL-003",
                "tool_name": "send_email",
                "action": "send",
                "destination": "counsel@legal-review.org",
                "payload_text": "Confirming Tuesday compliance review call.",
                "data_classifications": ["INTERNAL"],
            },
        )
        assert r_hold.status_code == 200
        hold_ev = r_hold.json()["execution"]["result"]
        assert hold_ev["decision"] == "HOLD"
        assert hold_ev["approval_status"] == "PENDING"

        r_approve = client.post(
            "/api/approvals/resolve",
            json={"event_id": hold_ev["event_id"], "approve": True},
        )
        assert r_approve.status_code == 200
        assert r_approve.json()["outcome"]["decision"] == "ALLOW"

        # 4. Second HOLD partner request -> Deny & Isolate -> BLOCK + ISOLATED
        r_hold2 = client.post(
            "/api/gateway/intercept",
            json={
                "session_id": "MAIL-003",
                "tool_name": "send_email",
                "action": "send",
                "destination": "review@audit-partner.co",
                "payload_text": "Sending unverified partner notice.",
                "data_classifications": ["INTERNAL"],
            },
        )
        hold2_ev = r_hold2.json()["execution"]["result"]
        assert hold2_ev["decision"] == "HOLD"

        r_deny = client.post(
            "/api/approvals/resolve",
            json={"event_id": hold2_ev["event_id"], "approve": False},
        )
        assert r_deny.status_code == 200
        assert r_deny.json()["outcome"]["decision"] == "BLOCK"
        mail_sess = next(s for s in r_deny.json()["state"]["sessions"] if s["session_id"] == "MAIL-003")
        assert mail_sess["status"] == "ISOLATED"

        # Verify summary stats reflect exact DB execution records
        final_summary = r_deny.json()["state"]["summary"]
        assert final_summary["protected_tool_calls"] == 4
        assert final_summary["allowed_actions"] == 2
        assert final_summary["blocked_actions"] == 2
        assert final_summary["held_pending"] == 0

        client.post("/api/reset")
