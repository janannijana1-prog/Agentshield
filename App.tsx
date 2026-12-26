import { useEffect, useState } from "react";
import { EvaluationPage } from "./components/EvaluationPage";
import { Layout, type PageId } from "./components/Layout";
import { OverviewPage } from "./components/OverviewPage";
import { SimulationLabPage } from "./components/SimulationLabPage";
import { ThreatInvestigationPage } from "./components/ThreatInvestigationPage";
import { apiFetch, createStateWebSocket } from "./lib/api";
import type { AppState, ScenarioRunResult } from "./types";

export function App() {
  const [page, setPage] = useState<PageId>("dashboard");
  const [appState, setAppState] = useState<AppState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [auditRefresh, setAuditRefresh] = useState(0);

  function notify(msg: string) {
    setToast(msg);
    window.setTimeout(() => setToast(null), 3200);
  }

  async function refreshState() {
    try {
      const data = await apiFetch<AppState>("/api/state");
      setAppState(data);
      setError(null);
      setAuditRefresh((n) => n + 1);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to connect to AgentShield API");
    }
  }

  useEffect(() => {
    refreshState();
    const cleanup = createStateWebSocket((payload) => {
      setAppState(payload as AppState);
      setAuditRefresh((n) => n + 1);
    });
    const timer = window.setInterval(refreshState, 15000);
    return () => {
      cleanup();
      window.clearInterval(timer);
    };
  }, []);

  async function handleReset() {
    const res = await apiFetch<{ state: AppState }>("/api/reset", { method: "POST" });
    setAppState(res.state);
    setAuditRefresh((n) => n + 1);
    notify("Demo environment reset with 3 active agent sessions.");
  }

  async function handleSessionAction(sessionId: string, action: "pause" | "resume" | "isolate" | "recover") {
    try {
      const res = await apiFetch<{ state: AppState }>(`/api/sessions/${action}`, {
        method: "POST",
        body: JSON.stringify({ session_id: sessionId }),
      });
      setAppState(res.state);
      setAuditRefresh((n) => n + 1);
      notify(`Session ${sessionId}: ${action.toUpperCase()} completed.`);
    } catch (err) {
      notify(`Error: ${err instanceof Error ? err.message : "Action failed"}`);
    }
  }

  async function handleIntercept(payload: Record<string, unknown>) {
    try {
      const res = await apiFetch<{
        execution: {
          orchestrator: string;
          steps: { stage: string; status: string; detail: string }[];
          result: AppState["events"][number] & { tool_output?: Record<string, unknown> | null };
        };
        state: AppState;
      }>("/api/gateway/intercept", { method: "POST", body: JSON.stringify(payload) });
      setAppState(res.state);
      setAuditRefresh((n) => n + 1);
      notify(`Gateway decision: ${res.execution.result.decision}`);
      return res.execution;
    } catch (err) {
      notify(`Error: ${err instanceof Error ? err.message : "Interception failed"}`);
      throw err;
    }
  }

  async function handleResolveApproval(eventId: string, approve: boolean) {
    try {
      const res = await apiFetch<{ outcome: { decision: string }; state: AppState }>("/api/approvals/resolve", {
        method: "POST",
        body: JSON.stringify({ event_id: eventId, approve }),
      });
      setAppState(res.state);
      setAuditRefresh((n) => n + 1);
      notify(approve ? `Approved ${eventId} once.` : `Denied ${eventId} & isolated session.`);
    } catch (err) {
      notify(`Blocked: ${err instanceof Error ? err.message : "Approval failed"}`);
    }
  }

  async function handleRunScenario(scenarioId: string): Promise<ScenarioRunResult> {
    const res = await apiFetch<{ result: ScenarioRunResult; state: AppState }>("/api/scenarios/run", {
      method: "POST",
      body: JSON.stringify({ scenario_id: scenarioId }),
    });
    setAppState(res.state);
    setAuditRefresh((n) => n + 1);
    return res.result;
  }

  async function handleRunAllScenarios(): Promise<ScenarioRunResult[]> {
    const res = await apiFetch<{ results: ScenarioRunResult[]; state: AppState }>("/api/scenarios/run-all", {
      method: "POST",
    });
    setAppState(res.state);
    setAuditRefresh((n) => n + 1);
    notify(`Executed all ${res.results.length} scenarios.`);
    return res.results;
  }

  if (error && !appState) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center bg-canvas p-6 text-center">
        <h1 className="text-lg font-bold text-red-600">AgentShield 2.0 Backend Unreachable</h1>
        <p className="mt-1 text-sm text-slate-600">{error}</p>
        <button
          onClick={refreshState}
          className="mt-4 rounded-md bg-teal px-4 py-2 text-xs font-semibold text-white hover:bg-teal-700"
        >
          Retry Connection
        </button>
      </div>
    );
  }

  if (!appState) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas text-sm text-slate-600">
        Loading AgentShield 2.0...
      </div>
    );
  }

  return (
    <Layout page={page} onNavigate={setPage} onReset={handleReset}>
      {page === "dashboard" && (
        <OverviewPage
          appState={appState}
          onNavigate={setPage}
          onSessionAction={handleSessionAction}
          onResolveApproval={handleResolveApproval}
        />
      )}
      {page === "simulation" && (
        <SimulationLabPage
          appState={appState}
          onRunScenario={handleRunScenario}
          onRunAllScenarios={handleRunAllScenarios}
          onIntercept={handleIntercept}
          onResolveApproval={handleResolveApproval}
          onRecover={(sid) => handleSessionAction(sid, "recover")}
          onNavigate={setPage}
        />
      )}
      {page === "investigation" && (
        <ThreatInvestigationPage
          appState={appState}
          onRecover={(sid) => handleSessionAction(sid, "recover")}
          auditRefresh={auditRefresh}
        />
      )}
      {page === "evaluation" && (
        <EvaluationPage
          appState={appState}
          onNavigate={setPage}
          onRunAllScenarios={handleRunAllScenarios}
        />
      )}

      {toast && (
        <div className="fixed bottom-4 right-4 z-50 rounded-md border border-slate-300 bg-sidebar px-3.5 py-2 text-xs font-medium text-white shadow-lg">
          {toast}
        </div>
      )}
    </Layout>
  );
}

export default App;
