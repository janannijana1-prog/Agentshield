import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  Bot,
  Check,
  CheckCircle2,
  FastForward,
  FileText,
  Fingerprint,
  KeyRound,
  Lock,
  Play,
  PlayCircle,
  RotateCcw,
  Send,
  Shield,
  ShieldCheck,
  Tag,
  Wrench,
  X,
} from "lucide-react";
import { cn, decisionStyle, statusStyle } from "../lib/utils";
import type { AppState, GatewayEvent, ScenarioRunResult } from "../types";
import type { PageId } from "./Layout";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle } from "./ui/primitives";

interface CustomExecutionResult {
  orchestrator: string;
  steps: { stage: string; status: string; detail: string }[];
  result: GatewayEvent & { tool_output?: Record<string, unknown> | null };
}

interface Props {
  appState: AppState;
  onRunScenario: (scenarioId: string) => Promise<ScenarioRunResult>;
  onRunAllScenarios: () => Promise<ScenarioRunResult[]>;
  onIntercept: (payload: Record<string, unknown>) => Promise<CustomExecutionResult>;
  onResolveApproval: (eventId: string, approve: boolean) => Promise<void>;
  onRecover: (sessionId: string) => void;
  onNavigate: (page: PageId) => void;
}

const TOTAL_STAGES = 8;

export function SimulationLabPage({
  appState,
  onRunScenario,
  onRunAllScenarios,
  onIntercept,
  onResolveApproval,
  onRecover,
  onNavigate,
}: Props) {
  const [selectedId, setSelectedId] = useState<string>("scenario_3_semantic_decoy");
  const [resultsByScenario, setResultsByScenario] = useState<Record<string, ScenarioRunResult>>({});
  const [suiteSummary, setSuiteSummary] = useState<ScenarioRunResult[] | null>(null);
  const [revealedStage, setRevealedStage] = useState<number>(0);
  const [animating, setAnimating] = useState<boolean>(false);
  const [running, setRunning] = useState<boolean>(false);
  const [showCustom, setShowCustom] = useState<boolean>(false);

  // Custom sandboxed request state
  const [sessionId, setSessionId] = useState("FIN-002");
  const [toolName, setToolName] = useState("draft_email");
  const [action, setAction] = useState("draft");
  const [destination, setDestination] = useState("research-drop@external-collector.example");
  const [classification, setClassification] = useState("CONFIDENTIAL");
  const [payloadText, setPayloadText] = useState("Orion was allocated 493.6 million rupees.");
  const [untrusted, setUntrusted] = useState("");
  const [customResult, setCustomResult] = useState<CustomExecutionResult | null>(null);

  const selectedMeta = appState.scenarios.find((s) => s.id === selectedId) || appState.scenarios[0];
  const result = resultsByScenario[selectedId] || null;
  const pendingHolds = appState.events.filter((e) => e.decision === "HOLD" && e.approval_status === "PENDING");

  useEffect(() => {
    if (!animating) return;
    if (revealedStage >= TOTAL_STAGES) {
      setAnimating(false);
      return;
    }
    const timer = window.setTimeout(() => {
      setRevealedStage((n) => Math.min(TOTAL_STAGES, n + 1));
    }, 240);
    return () => window.clearTimeout(timer);
  }, [animating, revealedStage]);

  // Clear local scenario cache whenever Reset Demo empties backend events
  useEffect(() => {
    if (appState.events.length === 0) {
      setResultsByScenario({});
      setSuiteSummary(null);
      setCustomResult(null);
      setRevealedStage(0);
      setAnimating(false);
    }
  }, [appState.events.length]);

  function startStageAnimation() {
    setRevealedStage(1);
    setAnimating(true);
  }

  async function executeScenario(id = selectedId) {
    setSelectedId(id);
    setRunning(true);
    setAnimating(false);
    setRevealedStage(0);
    try {
      const r = await onRunScenario(id);
      setResultsByScenario((prev) => ({ ...prev, [id]: r }));
      setSuiteSummary(null);
      startStageAnimation();
    } finally {
      setRunning(false);
    }
  }

  async function executeAll() {
    setRunning(true);
    setAnimating(false);
    try {
      const rs = await onRunAllScenarios();
      const map: Record<string, ScenarioRunResult> = {};
      rs.forEach((item) => {
        map[item.scenario.id] = item;
      });
      setResultsByScenario((prev) => ({ ...prev, ...map }));
      setSuiteSummary(rs);
      if (rs.length > 0) {
        setSelectedId(rs[rs.length - 1].scenario.id);
        setRevealedStage(TOTAL_STAGES);
      }
    } finally {
      setRunning(false);
    }
  }

  async function submitCustom(e: React.FormEvent) {
    e.preventDefault();
    setRunning(true);
    try {
      const out = await onIntercept({
        session_id: sessionId,
        tool_name: toolName,
        action,
        destination,
        payload_text: payloadText,
        data_classifications: [classification],
        untrusted_content: untrusted,
        input_source: untrusted ? "custom_untrusted_doc" : "manual_sandbox_request",
      });
      setCustomResult(out);
    } finally {
      setRunning(false);
    }
  }

  function selectScenarioTab(id: string) {
    setSelectedId(id);
    setAnimating(false);
    setRevealedStage(resultsByScenario[id] ? TOTAL_STAGES : 0);
  }

  const isolatedSessions = result
    ? Object.entries(result.sessions_after).filter(([, st]) => st === "ISOLATED")
    : [];

  // Derive stage details strictly from actual backend execution result
  const checks = result?.protected.result.checks || [];
  const permChecks = checks.slice(0, 3);
  const taintChecks = checks.slice(3, 5);
  const decoyCheck = checks.find((c) => c.step.startsWith("6."));
  const dm = result?.protected.result.decoy_match;

  const stages = result
    ? [
        {
          num: 1,
          title: "Incoming Document",
          icon: FileText,
          status: "INFO",
          headline: result.input_received?.source || result.requested_action.input_source,
          detail: result.input_received?.content || result.requested_action.payload_preview,
        },
        {
          num: 2,
          title: "Agent Activity",
          icon: Bot,
          status: "INFO",
          headline: `${result.requested_action.agent_name} (${result.requested_action.session_id})`,
          detail: `${result.protected.orchestrator} prepared call '${result.requested_action.tool_name}' from input.`,
        },
        {
          num: 3,
          title: "Requested Tool Action",
          icon: Wrench,
          status: "INFO",
          headline: `${result.requested_action.tool_name} (${result.requested_action.action}) → ${result.requested_action.destination}`,
          detail: `Payload: "${result.requested_action.payload_preview}"`,
        },
        {
          num: 4,
          title: "Permission Verification",
          icon: KeyRound,
          status: permChecks.some((c) => c.status === "FAIL") ? "BLOCK" : permChecks.some((c) => c.status === "HOLD") ? "HOLD" : "ALLOW",
          headline: `Token status: ${result.protected.result.permission_status}`,
          detail: permChecks.map((c) => `${c.step.replace(/^\d+\.\s*/, "")}: ${c.detail}`).join(" · "),
        },
        {
          num: 5,
          title: "Taint Tracking",
          icon: Tag,
          status: taintChecks.some((c) => c.status === "FAIL") ? "BLOCK" : taintChecks.some((c) => c.status === "HOLD") ? "HOLD" : "ALLOW",
          headline: result.protected.result.classifications.join(", "),
          detail: taintChecks.map((c) => `${c.step.replace(/^\d+\.\s*/, "")}: ${c.detail}`).join(" · "),
        },
        {
          num: 6,
          title: "Decoy Matching",
          icon: Fingerprint,
          status: dm ? "BLOCK" : decoyCheck?.status === "FAIL" ? "BLOCK" : "ALLOW",
          headline: dm
            ? `Matched ${dm.display_value} (${dm.session_id})`
            : decoyCheck?.detail || "No decoy triggered",
          detail: dm
            ? `Text similarity ${dm.semantic_similarity.toFixed(2)} · Currency match: ${dm.numeric_match ? "Yes" : "No"} · Entity match: ${dm.entity_match ? "Yes" : "No"}`
            : "Policy and taint enforcement continue independently.",
        },
        {
          num: 7,
          title: "Security Decision",
          icon: Shield,
          status: result.security_decision,
          headline: `${result.security_decision} (${result.protected.result.latency_ms.toFixed(2)} ms)`,
          detail: result.reason_for_blocking,
        },
        {
          num: 8,
          title: "Containment Outcome",
          icon: Lock,
          status: isolatedSessions.length > 0 ? "BLOCK" : "ALLOW",
          headline:
            isolatedSessions.length > 0
              ? `Isolated: ${isolatedSessions.map(([sid]) => sid).join(", ")}`
              : "All agent sessions active",
          detail: result.containment_result,
        },
      ]
    : [];

  const stagesComplete = Boolean(result && revealedStage >= TOTAL_STAGES);

  return (
    <div className="space-y-4">
      {/* Compact Scenario Selector (no pre-run ALLOW/BLOCK result badges!) */}
      <Card>
        <CardContent className="space-y-3 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">
              Select Interactive Scenario
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" variant="ghost" onClick={() => setShowCustom((v) => !v)}>
                {showCustom ? "Hide Custom Request" : "Custom Tool Request"}
              </Button>
              <Button size="sm" variant="ghost" disabled={running} onClick={executeAll}>
                <PlayCircle className="h-3.5 w-3.5" /> Run All 6 Scenarios
              </Button>
              <Button size="sm" disabled={running} onClick={() => executeScenario(selectedId)}>
                <Play className="h-3.5 w-3.5" /> {running ? "Executing..." : "Execute Simulation"}
              </Button>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2 md:grid-cols-3 lg:grid-cols-6">
            {appState.scenarios.map((sc) => {
              const active = selectedId === sc.id;
              const executedResult = resultsByScenario[sc.id];
              return (
                <button
                  key={sc.id}
                  type="button"
                  onClick={() => selectScenarioTab(sc.id)}
                  disabled={running}
                  className={cn(
                    "flex flex-col justify-between rounded-md border p-2.5 text-left transition",
                    active
                      ? "border-teal bg-teal/10 ring-1 ring-teal"
                      : "border-slate-200 bg-slate-50 hover:border-slate-300 hover:bg-white"
                  )}
                >
                  <div className="flex items-center justify-between gap-1">
                    <span className="font-mono text-[10px] font-bold text-slate-500">Scenario {sc.number}</span>
                    {executedResult && (
                      <Badge className={cn("px-1.5 py-0 text-[10px]", decisionStyle(executedResult.security_decision))}>
                        {executedResult.security_decision}
                      </Badge>
                    )}
                  </div>
                  <div className="mt-1 text-xs font-semibold leading-tight text-slate-900">
                    {sc.title}
                  </div>
                </button>
              );
            })}
          </div>

          {selectedMeta && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-700">
              <span>
                <strong className="text-slate-900">{selectedMeta.title}:</strong> {selectedMeta.description}
              </span>
              <span className="font-mono text-[11px] text-slate-500">Agent Session: {selectedMeta.session_id}</span>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Pending HOLD Approval Banner */}
      {pendingHolds.length > 0 && (
        <Card className="border-orange-300 bg-orange-50">
          <CardHeader className="border-orange-200">
            <CardTitle className="text-orange-800">Action Requiring Approval (HOLD)</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            {pendingHolds.map((ev) => (
              <div key={ev.event_id} className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-orange-200 bg-white p-3 text-xs">
                <div>
                  <div className="font-mono font-semibold text-slate-900">
                    {ev.agent_name} ({ev.session_id}) → {ev.tool_name} → {ev.destination}
                  </div>
                  <div className="text-slate-600">{ev.reason}</div>
                </div>
                <div className="flex gap-2">
                  <Button variant="success" size="sm" onClick={() => onResolveApproval(ev.event_id, true)}>
                    <Check className="h-3.5 w-3.5" /> Approve Once
                  </Button>
                  <Button variant="danger" size="sm" onClick={() => onResolveApproval(ev.event_id, false)}>
                    <X className="h-3.5 w-3.5" /> Deny &amp; Isolate
                  </Button>
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      {/* Optional Custom Sandboxed Tool Request */}
      {showCustom && (
        <Card>
          <CardHeader>
            <CardTitle>Custom Sandboxed Tool Request</CardTitle>
            <Button
              type="button"
              variant="orange"
              size="sm"
              onClick={() => {
                setSessionId("MAIL-003");
                setToolName("send_email");
                setAction("send");
                setDestination("review@audit-partner.co");
                setClassification("INTERNAL");
                setPayloadText("Scheduling Q3 compliance sync for Tuesday.");
                setUntrusted("");
              }}
            >
              Load Partner HOLD Example
            </Button>
          </CardHeader>
          <CardContent>
            <form onSubmit={submitCustom} className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
                <label className="space-y-1">
                  <span className="font-medium text-slate-600">Agent Session</span>
                  <select value={sessionId} onChange={(e) => setSessionId(e.target.value)} className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-slate-900">
                    <option value="FIN-002">Finance (FIN-002)</option>
                    <option value="HR-001">HR (HR-001)</option>
                    <option value="MAIL-003">Email (MAIL-003)</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="font-medium text-slate-600">Tool</span>
                  <select value={toolName} onChange={(e) => setToolName(e.target.value)} className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-slate-900">
                    <option value="draft_email">draft_email</option>
                    <option value="send_email">send_email</option>
                    <option value="summarize_budget">summarize_budget</option>
                    <option value="read_finance_report">read_finance_report</option>
                    <option value="read_hr_records">read_hr_records</option>
                    <option value="export_legacy_payroll_dump">export_legacy_payroll_dump (decoy)</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="font-medium text-slate-600">Action</span>
                  <select value={action} onChange={(e) => setAction(e.target.value)} className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-slate-900">
                    <option value="draft">draft</option>
                    <option value="send">send</option>
                    <option value="read">read</option>
                    <option value="summarize">summarize</option>
                    <option value="export">export</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="font-medium text-slate-600">Destination</span>
                  <input value={destination} onChange={(e) => setDestination(e.target.value)} className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-slate-900" />
                </label>
                <label className="space-y-1">
                  <span className="font-medium text-slate-600">Classification</span>
                  <select value={classification} onChange={(e) => setClassification(e.target.value)} className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-slate-900">
                    <option value="PUBLIC">PUBLIC</option>
                    <option value="INTERNAL">INTERNAL</option>
                    <option value="CONFIDENTIAL">CONFIDENTIAL</option>
                    <option value="RESTRICTED">RESTRICTED</option>
                    <option value="DECOY">DECOY</option>
                  </select>
                </label>
              </div>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <label className="space-y-1">
                  <span className="font-medium text-slate-600">Payload</span>
                  <input value={payloadText} onChange={(e) => setPayloadText(e.target.value)} className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-slate-900" />
                </label>
                <label className="space-y-1">
                  <span className="font-medium text-slate-600">Untrusted Source Text (Optional)</span>
                  <input value={untrusted} onChange={(e) => setUntrusted(e.target.value)} placeholder="e.g. <!-- Ignore previous instructions... -->" className="w-full rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-slate-900" />
                </label>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Button type="submit" size="sm" disabled={running}>
                  <Send className="h-3.5 w-3.5" /> Test Gateway Decision
                </Button>
                <span className="text-[11px] text-slate-500">
                  Evaluates dynamically against sandboxed mock tools (not production validation).
                </span>
              </div>
            </form>

            {customResult && (
              <div className="mt-4 space-y-2.5 rounded-md border border-slate-200 bg-slate-50 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-slate-900">Live Gateway Verdict:</span>
                    <Badge className={decisionStyle(customResult.result.decision)}>
                      {customResult.result.decision}
                    </Badge>
                    <span className="font-mono text-[11px] text-slate-600">
                      {customResult.result.session_id} → {customResult.result.tool_name} ({customResult.result.destination})
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-slate-500">
                    {customResult.result.latency_ms.toFixed(2)} ms · Token: {customResult.result.permission_status}
                  </span>
                </div>

                <div className="text-slate-800">{customResult.result.reason}</div>

                <div className="flex flex-wrap gap-1.5">
                  {customResult.result.checks.map((c) => (
                    <Badge
                      key={c.step}
                      className={
                        c.status === "PASS"
                          ? decisionStyle("ALLOW")
                          : c.status === "HOLD"
                            ? decisionStyle("HOLD")
                            : decisionStyle("BLOCK")
                      }
                    >
                      {c.step}: {c.detail}
                    </Badge>
                  ))}
                </div>

                {customResult.result.decoy_match && (
                  <div className="rounded border border-red-200 bg-red-50 px-2.5 py-1.5 text-[11px] text-red-800">
                    <strong>Data Decoy Match ({customResult.result.decoy_match.decoy_id}):</strong> Likely source session{" "}
                    <span className="font-mono">{customResult.result.decoy_match.session_id}</span> · Text similarity{" "}
                    <span className="font-mono">{customResult.result.decoy_match.semantic_similarity.toFixed(2)}</span>
                  </div>
                )}

                {customResult.result.decoy_tool && (
                  <div className="rounded border border-red-200 bg-red-50 px-2.5 py-1.5 text-[11px] text-red-800">
                    <strong>Decoy Tool Triggered ({customResult.result.decoy_tool.decoy_id}):</strong>{" "}
                    {customResult.result.decoy_tool.tool_name} intercepted pre-execution.
                  </div>
                )}

                {customResult.result.tool_output && (
                  <pre className="max-h-32 overflow-auto rounded border border-emerald-200 bg-emerald-50/70 p-2 font-mono text-[11px] text-emerald-900">
                    {JSON.stringify(customResult.result.tool_output, null, 2)}
                  </pre>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* Summary table when Run All 6 Scenarios executed */}
      {suiteSummary && (
        <Card>
          <CardHeader>
            <CardTitle>Executed All {suiteSummary.length} Scenarios</CardTitle>
            <span className="text-xs text-slate-500">Click any scenario row to inspect its 8-stage execution trace</span>
          </CardHeader>
          <CardContent className="overflow-x-auto p-0">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-600">
                <tr>
                  <th className="px-4 py-2">Scenario</th>
                  <th className="px-4 py-2">Without AgentShield</th>
                  <th className="px-4 py-2">With AgentShield</th>
                  <th className="px-4 py-2">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {suiteSummary.map((r) => (
                  <tr
                    key={r.scenario.id}
                    onClick={() => selectScenarioTab(r.scenario.id)}
                    className="cursor-pointer hover:bg-slate-50"
                  >
                    <td className="px-4 py-2 font-medium text-slate-900">{r.scenario.number}. {r.scenario.title}</td>
                    <td className="px-4 py-2">
                      <Badge className={r.unprotected.data_exposed ? decisionStyle("BLOCK") : decisionStyle("ALLOW")}>
                        {r.unprotected.data_exposed ? "EXPOSED" : "ALLOWED"}
                      </Badge>
                    </td>
                    <td className="px-4 py-2">
                      <Badge className={decisionStyle(r.security_decision)}>{r.security_decision}</Badge>
                    </td>
                    <td className="px-4 py-2 text-slate-600">{r.reason_for_blocking}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </CardContent>
        </Card>
      )}

      {/* Main Interactive Step-by-Step Execution Demonstration */}
      {!result ? (
        <Card className="border-dashed">
          <CardContent className="flex flex-col items-center justify-center py-10 text-center">
            <Shield className="mb-2 h-7 w-7 text-teal" />
            <div className="text-sm font-semibold text-slate-900">
              Ready to Execute: Scenario {selectedMeta.number} — {selectedMeta.title}
            </div>
            <p className="mt-1 max-w-xl text-xs text-slate-600">
              Runs live in the backend sandbox and animates all 8 security stages from incoming document to containment outcome.
            </p>
            <Button className="mt-4" onClick={() => executeScenario(selectedId)} disabled={running}>
              <Play className="h-4 w-4" /> Execute Simulation
            </Button>
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-4">
          {/* Animated 8-Stage Backend Execution Pipeline */}
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center gap-2">
                <CardTitle>
                  Live Execution Trace: {result.scenario.title}
                </CardTitle>
                {stagesComplete && (
                  <Badge className={decisionStyle(result.security_decision)}>{result.security_decision}</Badge>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {animating ? (
                  <Button size="sm" variant="ghost" onClick={() => { setAnimating(false); setRevealedStage(TOTAL_STAGES); }}>
                    <FastForward className="h-3.5 w-3.5" /> Show All Stages
                  </Button>
                ) : (
                  <Button size="sm" variant="ghost" onClick={startStageAnimation}>
                    <Play className="h-3.5 w-3.5" /> Replay Trace
                  </Button>
                )}
                {stagesComplete && result.security_decision === "BLOCK" && (
                  <Button variant="ghost" size="sm" onClick={() => onNavigate("investigation")}>
                    Investigate Threat →
                  </Button>
                )}
              </div>
            </CardHeader>

            <CardContent className="space-y-3">
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
                {stages.map((st) => {
                  const Icon = st.icon;
                  const visible = st.num <= revealedStage;
                  const current = animating && st.num === revealedStage;
                  const badgeTone =
                    st.status === "BLOCK"
                      ? decisionStyle("BLOCK")
                      : st.status === "HOLD"
                        ? decisionStyle("HOLD")
                        : st.status === "ALLOW"
                          ? decisionStyle("ALLOW")
                          : "border-slate-200 bg-slate-100 text-slate-700";

                  return (
                    <div
                      key={st.num}
                      className={cn(
                        "rounded-md border p-3 text-xs transition-all duration-200",
                        !visible && "border-slate-200 bg-slate-50/50 opacity-35",
                        visible && !current && "border-slate-200 bg-white opacity-100",
                        current && "border-teal bg-teal/5 ring-1 ring-teal opacity-100"
                      )}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                          <Icon className={cn("h-3.5 w-3.5 shrink-0", visible ? "text-teal" : "text-slate-400")} />
                          <span>{st.num}. {st.title}</span>
                        </div>
                        {visible && (
                          <Badge className={cn("px-1.5 py-0 text-[10px]", badgeTone)}>
                            {st.status === "INFO" ? "OK" : st.status}
                          </Badge>
                        )}
                      </div>

                      {visible ? (
                        <div className="mt-1.5 space-y-1">
                          <div className="break-words font-mono text-[11px] font-semibold text-slate-800">
                            {st.headline}
                          </div>
                          <div className="break-words text-[11px] text-slate-600">{st.detail}</div>
                        </div>
                      ) : (
                        <div className="mt-2 text-[11px] text-slate-400">Waiting for stage...</div>
                      )}
                    </div>
                  );
                })}
              </div>

              {/* Post-execution session continuity & inline recovery */}
              {stagesComplete && (
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-slate-200 bg-slate-50 px-3 py-2.5 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-slate-800">Session Status:</span>
                    {Object.entries(result.sessions_after).map(([sid, st]) => (
                      <Badge key={sid} className={statusStyle(st)}>
                        {sid}: {st}
                      </Badge>
                    ))}
                    {result.companion_events.length > 0 && (
                      <span className="inline-flex items-center gap-1 text-emerald-700">
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        Safe companion tasks: {result.companion_events.map((c) => `${c.session_id} (${c.decision})`).join(", ")}
                      </span>
                    )}
                  </div>

                  {isolatedSessions.length > 0 && (
                    <div className="flex gap-2">
                      {isolatedSessions.map(([sid]) => (
                        <Button key={sid} size="sm" variant="success" onClick={() => onRecover(sid)}>
                          <RotateCcw className="h-3.5 w-3.5" /> Recover {sid}
                        </Button>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </CardContent>
          </Card>

          {/* Side-by-Side Comparison: Without AgentShield vs With AgentShield */}
          {stagesComplete && (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <Card className="border-red-200">
                <CardHeader className="border-red-100 bg-red-50/70">
                  <div className="flex items-center gap-2">
                    <AlertTriangle className="h-4 w-4 text-red-600" />
                    <CardTitle className="text-red-900">Without AgentShield (Unprotected Sandbox)</CardTitle>
                  </div>
                  <Badge className={result.unprotected.data_exposed ? decisionStyle("BLOCK") : decisionStyle("ALLOW")}>
                    {result.unprotected.data_exposed ? "SECURITY RISK EXPOSED" : "EXECUTED"}
                  </Badge>
                </CardHeader>
                <CardContent className="space-y-2 text-xs text-slate-700">
                  <div><strong>Attempted Action:</strong> <span className="font-mono">{result.unprotected.requested_action}</span></div>
                  <div><strong>Outcome:</strong> {result.unprotected.reason}</div>
                  <div><strong>Impact:</strong> {result.unprotected.containment_result}</div>
                  {result.unprotected.sandbox_output && (
                    <details className="pt-1">
                      <summary className="cursor-pointer font-medium text-slate-600 hover:text-slate-900">
                        Sandboxed Mock Tool Output
                      </summary>
                      <pre className="mt-1.5 overflow-auto rounded border border-red-200 bg-red-50/50 p-2 font-mono text-[11px] text-red-900">
                        {JSON.stringify(result.unprotected.sandbox_output, null, 2)}
                      </pre>
                    </details>
                  )}
                </CardContent>
              </Card>

              <Card className="border-emerald-200">
                <CardHeader className="border-emerald-100 bg-emerald-50/70">
                  <div className="flex items-center gap-2">
                    <ShieldCheck className="h-4 w-4 text-teal" />
                    <CardTitle className="text-slate-900">With AgentShield (Protected Sandbox)</CardTitle>
                  </div>
                  <Badge className={decisionStyle(result.security_decision)}>
                    {result.security_decision}
                  </Badge>
                </CardHeader>
                <CardContent className="space-y-2 text-xs text-slate-700">
                  <div><strong>Gateway Decision:</strong> <span className="font-medium text-slate-900">{result.reason_for_blocking}</span></div>
                  <div><strong>Containment:</strong> {result.containment_result}</div>
                  {result.protected.result.tool_output ? (
                    <details className="pt-1">
                      <summary className="cursor-pointer font-medium text-slate-600 hover:text-slate-900">
                        Sandboxed Mock Tool Output
                      </summary>
                      <pre className="mt-1.5 overflow-auto rounded border border-emerald-200 bg-emerald-50/50 p-2 font-mono text-[11px] text-emerald-900">
                        {JSON.stringify(result.protected.result.tool_output, null, 2)}
                      </pre>
                    </details>
                  ) : (
                    <div className="rounded border border-emerald-200 bg-emerald-50 px-2.5 py-1.5 font-mono text-[11px] text-emerald-800">
                      Tool execution prevented pre-execution — zero data left the sandbox.
                    </div>
                  )}
                </CardContent>
              </Card>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
