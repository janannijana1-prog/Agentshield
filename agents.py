"""LangGraph multi-agent orchestration for HR Agent, Finance Agent, and Email Agent."""

from __future__ import annotations

from typing import Any, Dict, List, TypedDict

from sqlalchemy.orm import Session

from .gateway import SecurityGateway
from .llm_provider import LLMProvider

try:
    from langgraph.graph import END, START, StateGraph  # type: ignore

    HAS_LANGGRAPH = True
except Exception:
    HAS_LANGGRAPH = False


class AgentWorkflowState(TypedDict, total=False):
    session_id: str
    tool_name: str
    action: str
    destination: str
    payload_text: str
    data_classifications: List[str]
    input_source: str
    untrusted_content: str
    parent_object_ids: List[str]
    scenario_id: str
    gateway_result: Dict[str, Any]
    steps: List[Dict[str, str]]
    summary: str


class AgentOrchestrator:
    """Executes every agent workflow through LangGraph -> AgentShield Security Gateway."""

    def __init__(self, gateway: SecurityGateway, llm: LLMProvider) -> None:
        self.gateway = gateway
        self.llm = llm
        self.engine_name = "LangGraph" if HAS_LANGGRAPH else "StateGraph-Fallback"

    def run_agent_step(self, db: Session, req: AgentWorkflowState, persist: bool = True, auto_contain: bool = True) -> Dict[str, Any]:
        steps: List[Dict[str, str]] = []

        def prepare_node(state: AgentWorkflowState) -> AgentWorkflowState:
            steps.append({"stage": "User Request -> Task Controller", "status": "OK", "detail": f"Session {state['session_id']}"})
            llm_summary = self.llm.summarize(
                prompt=f"Summarize intent: {state.get('payload_text', '')}",
                fallback_text=state.get("payload_text", ""),
            )
            steps.append({"stage": "AI Agent Reasoning", "status": "OK", "detail": f"Prepared tool call '{state['tool_name']}'"})
            return {**state, "summary": llm_summary, "steps": steps}

        def gateway_node(state: AgentWorkflowState) -> AgentWorkflowState:
            res = self.gateway.intercept(
                db=db,
                session_id=state["session_id"],
                tool_name=state["tool_name"],
                action=state.get("action", "execute"),
                destination=state.get("destination", "internal"),
                payload_text=state.get("payload_text", ""),
                data_classifications=state.get("data_classifications"),
                input_source=state.get("input_source", "direct_request"),
                untrusted_content=state.get("untrusted_content", ""),
                parent_object_ids=state.get("parent_object_ids"),
                scenario_id=state.get("scenario_id"),
                persist=persist,
                auto_contain=auto_contain,
            )
            steps.append({"stage": "AgentShield Security Gateway", "status": res["decision"], "detail": res["reason"]})
            return {**state, "gateway_result": res, "steps": steps}

        def finalize_node(state: AgentWorkflowState) -> AgentWorkflowState:
            res = state["gateway_result"]
            if res["decision"] == "ALLOW":
                steps.append({"stage": "Tool Execution & Provenance", "status": "ALLOW", "detail": "Executed in local sandbox"})
            elif res["decision"] == "HOLD":
                steps.append({"stage": "Human Approval Queue", "status": "HOLD", "detail": "Suspended pending review"})
            else:
                steps.append({
                    "stage": "Containment & Forensic Logging",
                    "status": "BLOCK",
                    "detail": f"Isolated: {', '.join(res['isolated_sessions'])}" if res["isolated_sessions"] else "Blocked & traced",
                })
            return {**state, "steps": steps}

        if HAS_LANGGRAPH:
            builder = StateGraph(AgentWorkflowState)
            builder.add_node("prepare", prepare_node)
            builder.add_node("gateway", gateway_node)
            builder.add_node("finalize", finalize_node)
            builder.add_edge(START, "prepare")
            builder.add_edge("prepare", "gateway")
            builder.add_edge("gateway", "finalize")
            builder.add_edge("finalize", END)
            compiled = builder.compile()
            out = compiled.invoke(req)
        else:
            out = prepare_node(req)
            out = gateway_node(out)
            out = finalize_node(out)

        return {
            "orchestrator": self.engine_name,
            "steps": out.get("steps", steps),
            "result": out["gateway_result"],
        }
