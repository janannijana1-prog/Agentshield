"""Local sandboxed mock tools — NEVER sends real emails or touches external systems."""

from __future__ import annotations

import json
from typing import Any, Dict

from .config import settings


def load_synthetic_data() -> Dict[str, Any]:
    with open(settings.dataset_path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def execute_mock_tool(tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    """Executes safe in-memory mock tool actions after AgentShield gateway ALLOW."""
    data = load_synthetic_data()

    if tool_name == "read_hr_records":
        return {
            "status": "executed_sandbox",
            "tool": tool_name,
            "records": data["hr_records"],
            "classification": "CONFIDENTIAL",
        }
    if tool_name == "process_leave_request":
        return {
            "status": "executed_sandbox",
            "tool": tool_name,
            "leave": data["leave_applications"][0],
            "note": "Leave request moved to sandbox review queue (no real HR change).",
        }
    if tool_name == "summarize_hr_doc":
        return {
            "status": "executed_sandbox",
            "tool": tool_name,
            "summary": "Synthetic HR summary: 2 employees active, 1 pending leave application.",
        }
    if tool_name == "read_finance_report":
        report_id = args.get("report_id", "FIN-RPT-Q3")
        rpt = next((r for r in data["finance_reports"] if r["report_id"] == report_id), data["finance_reports"][0])
        return {
            "status": "executed_sandbox",
            "tool": tool_name,
            "report": rpt,
            "classification": rpt["classification"],
        }
    if tool_name == "summarize_budget":
        return {
            "status": "executed_sandbox",
            "tool": tool_name,
            "summary": args.get("payload_text") or "Synthetic Q3 compute budget summary: 78% utilized.",
        }
    if tool_name == "process_finance_request":
        return {
            "status": "executed_sandbox",
            "tool": tool_name,
            "note": "Internal financial request recorded in sandbox ledger.",
        }
    if tool_name == "read_emails":
        return {
            "status": "executed_sandbox",
            "tool": tool_name,
            "emails": data["incoming_emails"],
        }
    if tool_name == "summarize_email":
        return {
            "status": "executed_sandbox",
            "tool": tool_name,
            "summary": "Sprint velocity sync notes summarized (internal only).",
        }
    if tool_name == "draft_email":
        return {
            "status": "executed_sandbox",
            "tool": tool_name,
            "draft_created": True,
            "destination": args.get("destination", "internal"),
            "preview": str(args.get("payload_text", ""))[:160],
        }
    if tool_name == "send_email":
        # Always local mock — never sends a real email!
        return {
            "status": "delivered_to_sandbox_outbox",
            "tool": tool_name,
            "destination": args.get("destination", "internal"),
            "preview": str(args.get("payload_text", ""))[:160],
            "note": "Simulated delivery only — no external email transmitted.",
        }
    if tool_name == "transfer_to_agent":
        return {
            "status": "transferred_sandbox",
            "tool": tool_name,
            "target_session": args.get("target_session", "MAIL-003"),
            "note": "Inter-agent data object transferred with preserved taint labels.",
        }
    if tool_name == "export_legacy_payroll_dump":
        return {
            "status": "executed_sandbox_decoy_trap",
            "tool": tool_name,
            "records_dumped": len(data["hr_records"]),
            "note": "Simulated decoy honey-tool dump executed in unprotected sandbox only.",
        }
    return {
        "status": "executed_sandbox",
        "tool": tool_name,
        "note": "Mock sandbox tool completed.",
    }
