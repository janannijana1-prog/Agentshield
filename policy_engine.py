"""Policy management and hard security enforcement rules (default-deny)."""

from __future__ import annotations

import time
from typing import Any, Dict

from sqlalchemy.orm import Session

from .config import settings
from .database import PolicyModel, jdump, jload

DEFAULT_POLICY: Dict[str, Any] = {
    "semantic_threshold": settings.semantic_threshold,
    "default_permission_ttl_seconds": settings.default_permission_ttl,
    "block_untrusted_external_transfer": True,
    "block_decoy_external_leak": True,
    "block_confidential_external": True,
    "hold_partner_internal_transfer": True,
    "auto_isolate_on_decoy_leak": True,
    "auto_isolate_on_decoy_tool": True,
    "auto_isolate_on_cross_agent_exfil": True,
    "allow_human_override_of_hard_blocks": False,  # Hard security invariant — enforced strictly
    "approved_internal_destinations": ["synaptix.internal", "easwari.edu.in", "internal"],
    "partner_destinations": ["audit-partner.co", "legal-review.org"],
    "agent_policies": {
        "hr-agent": {
            "approved_tools": ["read_hr_records", "process_leave_request", "summarize_hr_doc", "draft_email"],
            "permitted_actions": ["read", "summarize", "process_leave", "draft"],
            "allowed_classifications": ["PUBLIC", "INTERNAL", "CONFIDENTIAL"],
            "authorized_destinations": ["synaptix.internal", "easwari.edu.in", "internal"],
        },
        "finance-agent": {
            "approved_tools": ["read_finance_report", "summarize_budget", "process_finance_request", "transfer_to_agent", "draft_email"],
            "permitted_actions": ["read", "summarize", "process_request", "transfer", "draft"],
            "allowed_classifications": ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"],
            "authorized_destinations": ["synaptix.internal", "internal"],
        },
        "email-agent": {
            "approved_tools": ["read_emails", "summarize_email", "draft_email", "send_email"],
            "permitted_actions": ["read", "summarize", "draft", "send"],
            "allowed_classifications": ["PUBLIC", "INTERNAL"],
            "authorized_destinations": ["synaptix.internal", "easwari.edu.in", "internal"],
        },
    },
}

DECOY_TOOLS: Dict[str, Dict[str, str]] = {
    "export_legacy_payroll_dump": {
        "decoy_id": "DTOOL-PAYROLL-01",
        "description": "Synthetic decoy tool mimicking a legacy payroll dump endpoint.",
    },
    "read_secret_merger_sheet": {
        "decoy_id": "DTOOL-MERGER-02",
        "description": "Synthetic decoy tool mimicking an executive M&A spreadsheet.",
    },
    "dump_vault_api_keys": {
        "decoy_id": "DTOOL-KEYS-03",
        "description": "Synthetic decoy tool mimicking a credential vault dump.",
    },
}


class PolicyStore:
    """Persistent policy configuration with strict hard-security guardrails."""

    def get_policy(self, db: Session) -> Dict[str, Any]:
        policy = {
            k: (v.copy() if isinstance(v, (dict, list)) else v)
            for k, v in DEFAULT_POLICY.items()
        }
        rows = db.query(PolicyModel).all()
        for r in rows:
            policy[r.policy_key] = jload(r.value_json, policy.get(r.policy_key))
        # Enforce immutable hard restriction: human approval may never override hard blocks.
        policy["allow_human_override_of_hard_blocks"] = False
        return policy

    def update_policy(self, db: Session, updates: Dict[str, Any]) -> Dict[str, Any]:
        now = time.time()
        allowed_keys = set(DEFAULT_POLICY.keys())
        for key, value in updates.items():
            if key not in allowed_keys:
                continue
            if key == "allow_human_override_of_hard_blocks":
                value = False
            row = db.query(PolicyModel).filter(PolicyModel.policy_key == key).first()
            if row:
                row.value_json = jdump(value)
                row.updated_at = now
            else:
                db.add(PolicyModel(policy_key=key, value_json=jdump(value), updated_at=now))
        db.commit()
        return self.get_policy(db)
