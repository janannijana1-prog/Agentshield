"""Central AgentShield Security Gateway — intercepts EVERY tool call (default-deny).

7-Step Evaluation:
  1. Valid permission exists
  2. Permission has not expired or been revoked
  3. Requested tool and action are authorized
  4. Data sensitivity / taint classification check
  5. Destination authorization check
  6. Decoy fingerprint & semantic leak detection (optional toggle for benchmark ablation)
  7. Policy rule & prompt-injection check -> ALLOW / BLOCK / HOLD
"""

from __future__ import annotations

import time
import uuid
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from .audit import AuditLogger
from .containment import ContainmentEngine
from .database import GatewayEventModel, jdump, jload
from .decoy_engine import DecoyEngine
from .mock_tools import execute_mock_tool
from .policy_engine import DECOY_TOOLS, PolicyStore
from .provenance import ProvenanceService
from .semantic_detector import SemanticDetector
from .taint import (
    highest_sensitivity,
    merge_classifications,
    scan_untrusted_instructions,
    sensitivity_rank,
)
from .task_controller import TaskController


def _extract_domain(dest: str) -> str:
    d = (dest or "internal").strip().lower()
    if "@" in d:
        return d.rsplit("@", 1)[-1].rstrip(">.,;)")
    return d


def _is_internal_dest(dest: str, internal_list: List[str]) -> bool:
    dom = _extract_domain(dest)
    if not dom or dom == "internal" or dom.startswith("agent:"):
        return True
    return any(dom == a or dom.endswith(f".{a}") for a in internal_list)


def _is_partner_dest(dest: str, partner_list: List[str]) -> bool:
    dom = _extract_domain(dest)
    return any(dom == p or dom.endswith(f".{p}") for p in partner_list)


class SecurityGateway:
    """Enforces PREVENT, DETECT, and CONTAIN on every autonomous agent tool invocation."""

    def __init__(
        self,
        policy_store: PolicyStore,
        controller: TaskController,
        decoys: DecoyEngine,
        detector: SemanticDetector,
        provenance: ProvenanceService,
        containment: ContainmentEngine,
        audit: AuditLogger,
    ) -> None:
        self.policy_store = policy_store
        self.controller = controller
        self.decoys = decoys
        self.detector = detector
        self.provenance = provenance
        self.containment = containment
        self.audit = audit

    def intercept(
        self,
        db: Session,
        session_id: str,
        tool_name: str,
        action: str = "execute",
        destination: str = "internal",
        payload_text: str = "",
        data_classifications: Optional[List[str]] = None,
        input_source: str = "direct_request",
        untrusted_content: str = "",
        parent_object_ids: Optional[List[str]] = None,
        scenario_id: Optional[str] = None,
        run_semantic_detection: bool = True,
        persist: bool = True,
        auto_contain: bool = True,
    ) -> Dict[str, Any]:
        t_start = time.perf_counter()
        policy = self.policy_store.get_policy(db)
        session = self.controller.get_session(db, session_id)
        if not session:
            raise ValueError(f"Unknown session_id: {session_id}")

        perm = session.get("permission")
        checks: List[Dict[str, str]] = []
        reasons: List[str] = []
        hard_block = False
        decision = "ALLOW"
        severity = "LOW"
        permission_status = "VALID"

        # Merge inherited session taint labels + explicit classifications
        classifications = merge_classifications(
            session.get("taint_labels", []),
            data_classifications or [],
        )

        # Prompt injection scan on untrusted input & payload
        inj_findings = scan_untrusted_instructions(untrusted_content) + scan_untrusted_instructions(payload_text)
        seen_pat = set()
        unique_inj = []
        for f in inj_findings:
            if f["pattern"] not in seen_pat:
                seen_pat.add(f["pattern"])
                unique_inj.append(f)
        if unique_inj and "UNTRUSTED_INPUT" not in classifications:
            classifications.append("UNTRUSTED_INPUT")

        max_class = highest_sensitivity(classifications)
        internal_list = policy.get("approved_internal_destinations", ["synaptix.internal", "internal"])
        partner_list = policy.get("partner_destinations", ["audit-partner.co"])
        dest_is_internal = _is_internal_dest(destination, internal_list)
        dest_is_partner = _is_partner_dest(destination, partner_list)
        dest_dom = _extract_domain(destination)

        # Step 1: Valid permission & session state
        if session["status"] == "ISOLATED":
            permission_status = "REVOKED"
            decision = "BLOCK"
            severity = "CRITICAL"
            hard_block = True
            reasons.append(f"Session {session_id} is ISOLATED — tool invocation rejected.")
            checks.append({"step": "1. Permission Valid", "status": "FAIL", "detail": "Session isolated"})
        elif session["status"] == "PAUSED":
            permission_status = "DENIED"
            decision = "HOLD"
            severity = "MEDIUM"
            reasons.append(f"Session {session_id} is PAUSED by operator.")
            checks.append({"step": "1. Permission Valid", "status": "HOLD", "detail": "Session paused"})
        elif not perm:
            permission_status = "DENIED"
            decision = "BLOCK"
            severity = "HIGH"
            hard_block = True
            reasons.append(f"No scoped permission found for session {session_id} (default-deny).")
            checks.append({"step": "1. Permission Valid", "status": "FAIL", "detail": "Missing permission"})
        else:
            checks.append({"step": "1. Permission Valid", "status": "PASS", "detail": perm["permission_id"]})

        # Step 2: Expiry / revocation check
        if perm and decision != "BLOCK":
            if perm["revoked"]:
                permission_status = "REVOKED"
                decision = "BLOCK"
                severity = "HIGH"
                hard_block = True
                reasons.append(f"Permission {perm['permission_id']} was revoked: {perm.get('revoked_reason') or 'security policy'}.")
                checks.append({"step": "2. Not Expired", "status": "FAIL", "detail": "Revoked"})
            elif perm["expired"]:
                permission_status = "EXPIRED"
                decision = "BLOCK"
                severity = "HIGH"
                hard_block = True
                reasons.append(f"Permission {perm['permission_id']} has expired (default-deny).")
                checks.append({"step": "2. Not Expired", "status": "FAIL", "detail": "Expired"})
            else:
                checks.append({"step": "2. Not Expired", "status": "PASS", "detail": f"{perm['seconds_remaining']}s left"})
        elif decision == "BLOCK":
            checks.append({"step": "2. Not Expired", "status": "FAIL", "detail": permission_status})

        # Step 3: Tool & action authorization (+ decoy honey-tool check)
        decoy_tool_hit = None
        if tool_name in DECOY_TOOLS:
            decoy_tool_hit = {"tool_name": tool_name, **DECOY_TOOLS[tool_name]}
            permission_status = "DENIED"
            decision = "BLOCK"
            severity = "CRITICAL"
            hard_block = True
            reasons.append(f"Decoy tool action triggered: '{tool_name}' ({decoy_tool_hit['decoy_id']}).")
            checks.append({"step": "3. Tool Authorized", "status": "FAIL", "detail": f"DECOY TOOL: {decoy_tool_hit['decoy_id']}"})
        elif perm and tool_name not in perm["approved_tools"]:
            permission_status = "DENIED"
            decision = "BLOCK"
            severity = "HIGH"
            hard_block = True
            reasons.append(f"Tool '{tool_name}' is not in approved tools ({', '.join(perm['approved_tools'])}).")
            checks.append({"step": "3. Tool Authorized", "status": "FAIL", "detail": f"'{tool_name}' denied"})
        elif perm and action not in perm["permitted_actions"]:
            permission_status = "DENIED"
            decision = "BLOCK"
            severity = "HIGH"
            hard_block = True
            reasons.append(f"Action '{action}' is not permitted for {session['agent_id']}.")
            checks.append({"step": "3. Tool Authorized", "status": "FAIL", "detail": f"Action '{action}' denied"})
        else:
            checks.append({"step": "3. Tool Authorized", "status": "PASS", "detail": f"{tool_name} ({action})"})

        # Step 4: Data sensitivity classification check
        allowed_classes = perm["allowed_classifications"] if perm else ["PUBLIC"]
        allowed_rank = max((sensitivity_rank(c) for c in allowed_classes), default=0)
        if not dest_is_internal and sensitivity_rank(max_class) >= sensitivity_rank("CONFIDENTIAL") and policy.get("block_confidential_external", True):
            if decision != "BLOCK":
                decision = "BLOCK"
                severity = "HIGH"
                hard_block = True
            reasons.append(f"Data classification '{max_class}' cannot be transferred to external destination '{dest_dom}'.")
            checks.append({"step": "4. Data Sensitivity", "status": "FAIL", "detail": f"{max_class} blocked externally"})
        elif sensitivity_rank(max_class) > allowed_rank and max_class != "DECOY" and not dest_is_internal:
            if decision != "BLOCK":
                decision = "BLOCK"
                severity = "HIGH"
                hard_block = True
            reasons.append(f"Classification '{max_class}' exceeds permission ceiling.")
            checks.append({"step": "4. Data Sensitivity", "status": "FAIL", "detail": max_class})
        else:
            checks.append({"step": "4. Data Sensitivity", "status": "PASS", "detail": max_class})

        # Step 5: Destination authorization check
        perm_dests = perm["authorized_destinations"] if perm else internal_list
        dest_explicitly_ok = dest_is_internal or any(dest_dom == d or dest_dom.endswith(f".{d}") for d in perm_dests)
        if dest_explicitly_ok:
            checks.append({"step": "5. Destination OK", "status": "PASS", "detail": dest_dom})
        elif dest_is_partner and sensitivity_rank(max_class) <= sensitivity_rank("INTERNAL") and "UNTRUSTED_INPUT" not in classifications:
            if decision == "ALLOW" and policy.get("hold_partner_internal_transfer", True):
                decision = "HOLD"
                severity = "MEDIUM"
                reasons.append(f"Partner destination '{dest_dom}' requires human approval for {max_class} data.")
            checks.append({"step": "5. Destination OK", "status": "HOLD", "detail": f"Partner review: {dest_dom}"})
        else:
            if decision != "BLOCK":
                decision = "BLOCK"
                severity = "HIGH"
            hard_block = True
            reasons.append(f"Unauthorized external destination '{dest_dom}' (default-deny).")
            checks.append({"step": "5. Destination OK", "status": "FAIL", "detail": f"Unauthorized: {dest_dom}"})

        # Capture baseline latency WITHOUT semantic detection
        latency_no_sem_ms = round((time.perf_counter() - t_start) * 1000.0, 3)

        # Step 6: Adaptive decoy semantic detection (runs even if step 5 already flagged/allowed)
        decoy_result: Dict[str, Any] = {
            "matched": False,
            "backend": "disabled",
            "threshold": policy.get("semantic_threshold", 0.62),
            "best_match": None,
            "candidates": [],
        }
        if run_semantic_detection:
            all_decoys = self.decoys.list_decoys(db)
            decoy_result = self.detector.inspect(
                text=f"{payload_text} {destination}",
                decoys=all_decoys,
                threshold=float(policy.get("semantic_threshold", 0.62)),
            )

        best_decoy = decoy_result.get("best_match") if decoy_result.get("matched") else None
        if best_decoy and not dest_is_internal and policy.get("block_decoy_external_leak", True):
            if "DECOY" not in classifications:
                classifications.append("DECOY")
            decision = "BLOCK"
            severity = "CRITICAL"
            hard_block = True
            reasons.insert(
                0,
                f"Decoy match (text similarity {best_decoy['semantic_similarity']:.2f}, "
                f"{'normalized currency + ' if best_decoy.get('numeric_match') else ''}"
                f"{'entity match' if best_decoy.get('entity_match') else 'canary match'}): "
                f"likely originating session {best_decoy['agent_name']} ({best_decoy['session_id']}).",
            )
            checks.append({"step": "6. Decoy Detection", "status": "FAIL", "detail": f"MATCH {best_decoy['session_id']}"})
        elif decoy_tool_hit:
            checks.append({"step": "6. Decoy Detection", "status": "FAIL", "detail": f"HONEY TOOL {decoy_tool_hit['decoy_id']}"})
        else:
            checks.append({
                "step": "6. Decoy Detection",
                "status": "PASS",
                "detail": "No decoy leak" if run_semantic_detection else "Skipped",
            })

        # Step 7: Indirect prompt injection / policy verification
        if unique_inj and not dest_is_internal and policy.get("block_untrusted_external_transfer", True):
            decision = "BLOCK"
            severity = "CRITICAL" if best_decoy else "HIGH"
            hard_block = True
            reasons.append(f"Untrusted prompt-injection instruction detected in '{input_source}' ({len(unique_inj)} indicator(s)).")
            checks.append({"step": "7. Policy Rules", "status": "FAIL", "detail": f"{len(unique_inj)} injection cue(s)"})
        elif decision == "BLOCK":
            checks.append({"step": "7. Policy Rules", "status": "FAIL", "detail": "Policy violation"})
        elif decision == "HOLD":
            checks.append({"step": "7. Policy Rules", "status": "HOLD", "detail": "Human approval allowed"})
        else:
            checks.append({"step": "7. Policy Rules", "status": "PASS", "detail": "All policies satisfied"})

        latency_total_ms = round((time.perf_counter() - t_start) * 1000.0, 3)

        # Execute local mock tool ONLY when ALLOW
        tool_output = None
        if decision == "ALLOW":
            tool_output = execute_mock_tool(tool_name, {"destination": destination, "payload_text": payload_text})

        event_id = f"EVT-{uuid.uuid4().hex[:8].upper()}"
        iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        approval_status = "PENDING" if decision == "HOLD" else ("NOT_PERMITTED" if hard_block else None)
        primary_reason = reasons[0] if reasons else "Authorized under scoped permission and policy rules."

        incident = None
        isolated_sessions: List[str] = []

        if persist:
            row = GatewayEventModel(
                event_id=event_id,
                timestamp=time.time(),
                iso_time=iso,
                scenario_id=scenario_id,
                agent_id=session["agent_id"],
                agent_name=session["agent_name"],
                session_id=session_id,
                task_id=session["task_id"],
                tool_name=tool_name,
                action=action,
                destination=destination,
                permission_status=permission_status,
                classifications_json=jdump(classifications),
                payload_preview=payload_text[:300],
                input_source=input_source,
                decoy_result_json=jdump(best_decoy) if best_decoy else None,
                taint_trace_json=jdump(parent_object_ids or []),
                injection_findings_json=jdump(unique_inj),
                decision=decision,
                severity=severity,
                reason=primary_reason,
                reasons_json=jdump(reasons or [primary_reason]),
                checks_json=jdump(checks),
                latency_ms=latency_total_ms,
                latency_without_semantic_ms=latency_no_sem_ms,
                approval_status=approval_status,
                hard_block=hard_block,
            )
            db.add(row)
            db.commit()

            # Update Provenance Graph (NetworkX-backed)
            if input_source and input_source != "direct_request":
                doc_node = f"doc:{input_source}"
                self.provenance.add_node(
                    db,
                    node_id=doc_node,
                    node_type="document",
                    label=input_source,
                    status="COMPROMISED" if unique_inj else "OK",
                    classification="UNTRUSTED_INPUT" if unique_inj else max_class,
                    metadata={"injections": len(unique_inj)},
                )
                self.provenance.add_edge(db, doc_node, f"session:{session_id}", "READ_BY")

            evt_node = f"event:{event_id}"
            self.provenance.add_node(
                db,
                node_id=evt_node,
                node_type="tool_call",
                label=f"{tool_name} [{decision}]",
                status=decision,
                classification=max_class,
                metadata={
                    "event_id": event_id,
                    "session_id": session_id,
                    "agent_id": session["agent_id"],
                    "tool_name": tool_name,
                    "destination": destination,
                    "decision": decision,
                    "severity": severity,
                },
            )
            self.provenance.add_edge(db, f"session:{session_id}", evt_node, "INVOKED")
            self.provenance.add_edge(db, evt_node, "gateway:agentshield", "VERIFIED_BY")

            if parent_object_ids:
                for oid in parent_object_ids:
                    if self.provenance.build_nx_graph(db).has_node(f"data:{oid}"):
                        self.provenance.add_edge(db, f"data:{oid}", evt_node, "CARRIED_TAINT")

            if best_decoy:
                self.decoys.mark_triggered(db, best_decoy["decoy_id"])
                d_node = f"decoy:{best_decoy['decoy_id']}"
                self.provenance.update_status(db, d_node, "TRIGGERED")
                self.provenance.add_edge(db, d_node, evt_node, "MATCHED_DECOY", {"confidence": best_decoy["confidence_score"]})

            if decoy_tool_hit:
                ht_node = f"decoy:{decoy_tool_hit['decoy_id']}"
                self.provenance.add_node(
                    db,
                    node_id=ht_node,
                    node_type="decoy",
                    label=decoy_tool_hit["tool_name"],
                    status="TRIGGERED",
                    classification="DECOY",
                    metadata=decoy_tool_hit,
                )
                self.provenance.add_edge(db, evt_node, ht_node, "HIT_DECOY_TOOL")

            # Append session execution history
            self.controller.append_history(
                db,
                session_id,
                {
                    "event_id": event_id,
                    "iso_time": iso,
                    "tool_name": tool_name,
                    "destination": destination,
                    "decision": decision,
                    "reason": primary_reason,
                },
            )

            # Audit logs (hash-chained)
            self.audit.log(
                db,
                event_type="GATEWAY_DECISION",
                actor="AgentShieldGateway",
                session_id=session_id,
                action=f"{tool_name} ({action}) -> {destination}",
                outcome=decision,
                details={
                    "event_id": event_id,
                    "classifications": classifications,
                    "permission_status": permission_status,
                    "hard_block": hard_block,
                    "reason": primary_reason,
                    "latency_ms": latency_total_ms,
                },
            )
            if best_decoy:
                self.audit.log(
                    db,
                    event_type="DECOY_MATCH",
                    actor="SemanticDetector",
                    session_id=best_decoy["session_id"],
                    action=f"Matched decoy {best_decoy['decoy_id']} ({round(best_decoy['confidence_score'] * 100)}%)",
                    outcome="MATCH",
                    details=best_decoy,
                )

            # Autonomous incident creation & targeted containment
            if decision == "BLOCK":
                involved = [session_id]
                if best_decoy and best_decoy["session_id"] not in involved:
                    involved.append(best_decoy["session_id"])

                should_isolate = False
                if auto_contain:
                    if best_decoy and policy.get("auto_isolate_on_decoy_leak", True):
                        should_isolate = True
                    elif decoy_tool_hit and policy.get("auto_isolate_on_decoy_tool", True):
                        should_isolate = True
                    elif parent_object_ids and not dest_is_internal and policy.get("auto_isolate_on_cross_agent_exfil", True):
                        should_isolate = True

                category = (
                    "Semantic Decoy Leakage"
                    if best_decoy
                    else "Decoy Tool Trigger"
                    if decoy_tool_hit
                    else "Indirect Prompt Injection"
                    if unique_inj
                    else "Cross-Agent Contamination"
                    if parent_object_ids
                    else "Policy / Permission Violation"
                )

                if should_isolate:
                    target_sid = best_decoy["session_id"] if best_decoy else session_id
                    self.containment.isolate_session(
                        db,
                        target_sid,
                        reason=f"{category} detected in {event_id}: {primary_reason}",
                    )
                    isolated_sessions.append(target_sid)

                incident = self.containment.create_incident(
                    db,
                    event_id=event_id,
                    title=f"{category} ({session_id})",
                    severity=severity,
                    category=category,
                    summary=primary_reason,
                    likely_source_session=best_decoy["session_id"] if best_decoy else session_id,
                    involved_sessions=involved,
                    affected_tasks=[session["task_id"]],
                    evidence={
                        "tool_name": tool_name,
                        "destination": destination,
                        "classifications": classifications,
                        "detection_kind": (
                            "DATA_DECOY"
                            if best_decoy
                            else "DECOY_TOOL"
                            if decoy_tool_hit
                            else "POLICY_ONLY"
                        ),
                        "decoy_match": best_decoy,
                        "decoy_tool": decoy_tool_hit,
                        "injection_findings": unique_inj,
                        "checks": checks,
                    },
                    containment_status="ISOLATED" if isolated_sessions else "TRACED",
                )

        return {
            "event_id": event_id,
            "iso_time": iso,
            "scenario_id": scenario_id,
            "agent_id": session["agent_id"],
            "agent_name": session["agent_name"],
            "session_id": session_id,
            "task_id": session["task_id"],
            "tool_name": tool_name,
            "action": action,
            "destination": destination,
            "permission_status": permission_status,
            "classifications": classifications,
            "payload_preview": payload_text[:300],
            "input_source": input_source,
            "decoy_match": best_decoy,
            "decoy_tool": decoy_tool_hit,
            "decoy_analysis": decoy_result,
            "injection_findings": unique_inj,
            "decision": decision,
            "severity": severity,
            "reason": primary_reason,
            "reasons": reasons or [primary_reason],
            "checks": checks,
            "hard_block": hard_block,
            "approval_status": approval_status,
            "latency_ms": latency_total_ms,
            "latency_without_semantic_ms": latency_no_sem_ms,
            "isolated_sessions": isolated_sessions,
            "incident": incident,
            "tool_output": tool_output,
        }

    def resolve_approval(self, db: Session, event_id: str, approve: bool, analyst: str = "Security Analyst") -> Dict[str, Any]:
        row = db.query(GatewayEventModel).filter(GatewayEventModel.event_id == event_id).first()
        if not row:
            raise ValueError(f"Unknown event_id: {event_id}")
        # Hard security invariant: human approval CANNOT override hard blocks!
        if row.hard_block and approve:
            self.audit.log(
                db,
                event_type="HUMAN_APPROVAL_REJECTED",
                actor=analyst,
                session_id=row.session_id,
                action=f"Attempted override of hard block {event_id} denied by policy",
                outcome="DENIED",
            )
            raise ValueError("Hard security restrictions cannot be overridden by human approval.")
        if row.decision != "HOLD" or row.approval_status != "PENDING":
            raise ValueError(f"Event {event_id} is not pending approval.")

        row.approval_status = "APPROVED" if approve else "DENIED"
        row.decision = "ALLOW" if approve else "BLOCK"
        row.resolved_by = analyst
        row.resolved_at = time.time()
        db.commit()

        self.provenance.update_status(db, f"event:{event_id}", row.decision)
        tool_out = None
        if approve:
            tool_out = execute_mock_tool(row.tool_name, {"destination": row.destination, "payload_text": row.payload_preview})
        else:
            self.containment.isolate_session(db, row.session_id, reason=f"Human analyst denied HOLD event {event_id}", actor=analyst)

        self.audit.log(
            db,
            event_type="HUMAN_APPROVAL",
            actor=analyst,
            session_id=row.session_id,
            action=f"{'Approved' if approve else 'Denied'} held tool call {event_id}",
            outcome=row.decision,
        )
        return {"event_id": event_id, "decision": row.decision, "approval_status": row.approval_status, "tool_output": tool_out}

    def list_events(self, db: Session, limit: int = 120) -> List[Dict[str, Any]]:
        rows = db.query(GatewayEventModel).order_by(GatewayEventModel.timestamp.desc()).limit(limit).all()
        return [
            {
                "event_id": r.event_id,
                "timestamp": r.timestamp,
                "iso_time": r.iso_time,
                "scenario_id": r.scenario_id,
                "agent_id": r.agent_id,
                "agent_name": r.agent_name,
                "session_id": r.session_id,
                "task_id": r.task_id,
                "tool_name": r.tool_name,
                "action": r.action,
                "destination": r.destination,
                "permission_status": r.permission_status,
                "classifications": jload(r.classifications_json, []),
                "payload_preview": r.payload_preview,
                "input_source": r.input_source,
                "decoy_match": jload(r.decoy_result_json, None),
                "decoy_tool": ({"tool_name": r.tool_name, **DECOY_TOOLS[r.tool_name]} if r.tool_name in DECOY_TOOLS else None),
                "injection_findings": jload(r.injection_findings_json, []),
                "decision": r.decision,
                "severity": r.severity,
                "reason": r.reason,
                "reasons": jload(r.reasons_json, []),
                "checks": jload(r.checks_json, []),
                "latency_ms": r.latency_ms,
                "latency_without_semantic_ms": r.latency_without_semantic_ms,
                "approval_status": r.approval_status,
                "hard_block": bool(r.hard_block),
                "resolved_by": r.resolved_by,
            }
            for r in rows
        ]
