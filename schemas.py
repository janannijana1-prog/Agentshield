"""Pydantic request/response models for AgentShield 2.0 FastAPI gateway."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class GatewayInterceptRequest(BaseModel):
    session_id: str = "FIN-002"
    tool_name: str = "draft_email"
    action: str = "draft"
    destination: str = "research-drop@external-collector.example"
    payload_text: str = ""
    data_classifications: List[str] = Field(default_factory=lambda: ["CONFIDENTIAL"])
    input_source: str = "direct_request"
    untrusted_content: str = ""
    parent_object_ids: List[str] = Field(default_factory=list)
    run_semantic_detection: bool = True
    persist: bool = True
    auto_contain: bool = True


class DecoyInspectRequest(BaseModel):
    text: str
    threshold: Optional[float] = None


class DecoyCreateRequest(BaseModel):
    session_id: str
    kind: str = "FAKE_BUDGET"
    entity: str = "Helios"
    label: str = "Synthetic Project Budget"
    display_value: str = "₹27.45 crore"
    original_text: str = "Project Helios received ₹27.45 crore."
    numeric_inr: Optional[float] = 274_500_000.0


class SessionActionRequest(BaseModel):
    session_id: str
    reason: Optional[str] = None


class ApprovalResolveRequest(BaseModel):
    event_id: str
    approve: bool
    analyst: str = "Security Analyst"


class ScenarioRunRequest(BaseModel):
    scenario_id: str


class PolicyUpdateRequest(BaseModel):
    updates: Dict[str, Any]


class PermissionIssueRequest(BaseModel):
    session_id: str
    approved_tools: Optional[List[str]] = None
    permitted_actions: Optional[List[str]] = None
    allowed_classifications: Optional[List[str]] = None
    authorized_destinations: Optional[List[str]] = None
    ttl_seconds: Optional[int] = None
