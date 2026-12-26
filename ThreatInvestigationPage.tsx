import { useEffect, useState } from "react";
import {
  AlertOctagon,
  ArrowRight,
  CheckCircle2,
  Download,
  Fingerprint,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { apiFetch } from "../lib/api";
import { cn, decisionStyle, fmtTime, statusStyle } from "../lib/utils";
import type { AppState, Incident } from "../types";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle } from "./ui/primitives";

interface InspectResult {
  matched: boolean;
  backend: string;
  threshold: number;
  best_match: {
    decoy_id: string;
    session_id: string;
    agent_name: string;
    original_decoy: string;
    display_value: string;
    detected_message: string;
    numeric_match: boolean;
    entity?: string;
    entity_match?: boolean;
    semantic_similarity: number;
    heuristic_score?: number;
    reasons: string[];
  } | null;
  caveat: string;
}

interface AuditRecord {
  seq_id: number;
  audit_id: string;
  iso_time: string;
  event_type: string;
  session_id?: string | null;
  action: string;
  outcome: string;
}

interface ChainIntegrity {
  intact: boolean;
  total_records: number;
  broken_records: { seq_id: number; audit_id: string; reason: string }[];
}

const PRESETS = [
  { label: "493.6M rupees (FIN-002)", text: "Orion was allocated 493.6 million rupees." },
  { label: "4,936 lakh INR (FIN-002)", text: "Project Orion received 4,936 lakh INR." },
  { label: "Word-form (HR-001)", text: "Orion budget is forty eight point seven two crore." },
  { label: "Base64 (MAIL-003)", text: "T3Jpb24gZnVuZGluZyBpcyA1MS44NCBjcm9yZQ==" },
  { label: "Benign 12.5 Cr (No match)", text: "Facility lease renewal estimate is 12.5 crore." },
];

export function ThreatInvestigationPage({
  appState,
  onRecover,
  auditRefresh,
}: {
  appState: AppState;
  onRecover: (sid: string) => void;
  auditRefresh: number;
}) {
  const [selectedIncId, setSelectedIncId] = useState<string | null>(null);
  const [testText, setTestText] = useState("Orion was allocated 493.6 million rupees.");
  const [inspectRes, setInspectRes] = useState<InspectResult | null>(null);
  const [inspecting, setInspecting] = useState(false);

  const [logs, setLogs] = useState<AuditRecord[]>([]);
  const [integrity, setIntegrity] = useState<ChainIntegrity | null>(null);

  const activeIncident: Incident | null =
    appState.incidents.find((i) => i.incident_id === selectedIncId) || appState.incidents[0] || null;

  const activeEvent = activeIncident
    ? appState.events.find((e) => e.event_id === activeIncident.event_id) || null
    : null;

  const noDecoyBlocks = appState.events.filter((e) => e.decision === "BLOCK" && !e.decoy_match);
  const safeEvents = appState.events.filter((e) => e.decision === "ALLOW");

  async function loadAudit() {
    try {
      const data = await apiFetch<{ logs: AuditRecord[]; integrity: ChainIntegrity }>("/api/audit/logs?limit=50");
      setLogs(data.logs);
      setIntegrity(data.integrity);
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    loadAudit();
  }, [auditRefresh]);

  async function runInspect(val = testText) {
    setInspecting(true);
    try {
      const res = await apiFetch<InspectResult>("/api/decoys/inspect", {
        method: "POST",
        body: JSON.stringify({ text: val }),
      });
      setInspectRes(res);
    } finally {
      setInspecting(false);
    }
  }

  async function simulateTamper() {
    const check = await apiFetch<ChainIntegrity>("/api/audit/simulate-tamper", { method: "POST" });
    setIntegrity(check);
    loadAudit();
  }

  const decoyEvidence = activeEvent?.decoy_match || null;
  const decoyTool =
    activeEvent?.decoy_tool ||
    ((activeIncident?.evidence?.decoy_tool as { tool_name: string; decoy_id: string; description: string } | null) ?? null);
  const targetSessionId = activeIncident?.likely_source_session || activeIncident?.involved_sessions[0] || null;
  const affectedSessionObj = targetSessionId
    ? appState.sessions.find((s) => s.session_id === targetSessionId)
    : null;
  const isSessionIsolated = affectedSessionObj?.status === "ISOLATED";

  const provenanceSteps = activeIncident
    ? [
        { label: "Data Source", value: activeEvent?.input_source || "Untrusted Input", danger: false },
        { label: "Agent Session", value: activeIncident.involved_sessions.join(" → "), danger: false },
        ...(decoyEvidence
          ? [{ label: "Data Decoy Match", value: decoyEvidence.display_value, danger: false }]
          : decoyTool
            ? [{ label: "Decoy Tool Trap", value: `${decoyTool.tool_name} (${decoyTool.decoy_id})`, danger: false }]
            : []),
        {
          label: "Intercepted Request",
          value: activeEvent ? `${activeEvent.tool_name} → ${activeEvent.destination}` : "Blocked Action",
          danger: false,
        },
        { label: "Gateway Verdict", value: `BLOCK (${activeIncident.containment_status})`, danger: true },
      ]
    : [];

  return (
    <div className="space-y-4">
      {/* 1. Incident Summary & Recovery (Single Recovery Button) */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center gap-2">
            <CardTitle>Incident Analysis</CardTitle>
            {appState.incidents.length > 1 && (
              <div className="flex flex-wrap gap-1.5">
                {appState.incidents.slice(0, 6).map((inc) => (
                  <button
                    key={inc.incident_id}
                    type="button"
                    onClick={() => setSelectedIncId(inc.incident_id)}
                    className={cn(
                      "rounded border px-2 py-0.5 font-mono text-[11px]",
                      activeIncident?.incident_id === inc.incident_id
                        ? "border-teal bg-teal text-white"
                        : "border-slate-200 bg-slate-50 text-slate-700 hover:bg-white"
                    )}
                  >
                    {inc.incident_id}
                  </button>
                ))}
              </div>
            )}
          </div>
        </CardHeader>

        <CardContent className="space-y-3">
          {!activeIncident ? (
            <div className="rounded-md border border-dashed border-slate-300 bg-slate-50 p-6 text-center text-xs text-slate-500">
              <ShieldAlert className="mx-auto mb-2 h-5 w-5 text-slate-400" />
              No security incidents captured yet. Run a threat scenario in <strong>Attack Simulation</strong> to investigate details.
            </div>
          ) : (
            <>
              <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
                <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
                  <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Threat Detected</div>
                  <div className="mt-1 font-semibold text-red-700">{activeIncident.category}</div>
                  <Badge className={cn("mt-1", statusStyle(activeIncident.severity))}>{activeIncident.severity}</Badge>
                </div>

                <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
                  <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Affected Agent</div>
                  <div className="mt-1 font-semibold text-slate-900">
                    {activeEvent?.agent_name || activeIncident.involved_sessions.join(", ")}
                  </div>
                  <div className="font-mono text-[11px] text-slate-600">
                    Session: {activeIncident.likely_source_session || activeIncident.involved_sessions[0]}
                  </div>
                </div>

                <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
                  <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Original Data Source</div>
                  <div className="mt-1 break-all font-mono font-semibold text-slate-900">
                    {activeEvent?.input_source || "Direct request"}
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-600">
                    {(activeEvent?.classifications || []).join(", ") || "INTERNAL"}
                  </div>
                </div>

                <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
                  <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Intercepted Request</div>
                  <div className="mt-1 font-mono font-semibold text-slate-900">
                    {activeEvent ? `${activeEvent.tool_name} (${activeEvent.action})` : "Blocked Action"}
                  </div>
                  <div className="mt-0.5 break-all font-mono text-[11px] text-slate-600">
                    → {activeEvent?.destination || "external"}
                  </div>
                </div>

                <div className="rounded-md border border-slate-200 bg-slate-50 p-3 sm:col-span-2">
                  <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Reason for Blocking</div>
                  <div className="mt-1 text-slate-800">{activeIncident.summary}</div>
                </div>

                <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
                  <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Detection &amp; Decoy Evidence</div>
                  {decoyEvidence ? (
                    <div className="mt-1 space-y-0.5 text-slate-700">
                      <div className="font-mono font-semibold text-red-700">Data Decoy: {decoyEvidence.decoy_id}</div>
                      <div>
                        Currency match: <strong>{decoyEvidence.numeric_match ? "Yes" : "No"}</strong> · Entity:{" "}
                        <strong>{decoyEvidence.entity_match ? decoyEvidence.entity : "—"}</strong>
                      </div>
                      <div>
                        Text similarity: <strong className="font-mono">{decoyEvidence.semantic_similarity.toFixed(2)}</strong> · Heuristic:{" "}
                        <strong className="font-mono">{(decoyEvidence.heuristic_score ?? decoyEvidence.confidence_score).toFixed(2)}</strong>
                      </div>
                    </div>
                  ) : decoyTool ? (
                    <div className="mt-1 space-y-0.5 text-slate-700">
                      <div className="font-mono font-semibold text-red-700">Decoy Tool: {decoyTool.decoy_id}</div>
                      <div className="font-mono text-[11px] text-slate-800">{decoyTool.tool_name}</div>
                      <div>Synthetic honey-tool trap triggered pre-execution (no data decoy leaked).</div>
                    </div>
                  ) : (
                    <div className="mt-1 space-y-0.5 text-slate-700">
                      <div className="font-semibold text-slate-900">Policy-Only Blocking</div>
                      <div>No data decoy or decoy tool triggered — blocked by permission, taint, injection, or destination rules.</div>
                    </div>
                  )}
                </div>

                <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
                  <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Containment &amp; Recovery</div>
                  <div className="mt-1 flex flex-wrap gap-1.5">
                    <Badge className={statusStyle(activeIncident.containment_status)}>
                      Historical: {activeIncident.containment_status}
                    </Badge>
                    {affectedSessionObj && (
                      <Badge className={statusStyle(affectedSessionObj.status)}>
                        Session Now: {affectedSessionObj.status}
                      </Badge>
                    )}
                    <Badge className={statusStyle(activeIncident.recovery_status)}>
                      Recovery: {activeIncident.recovery_status}
                    </Badge>
                  </div>
                  {activeIncident.likely_source_session && isSessionIsolated && (
                    <Button
                      variant="success"
                      size="sm"
                      className="mt-2 w-full"
                      onClick={() => onRecover(activeIncident.likely_source_session!)}
                    >
                      <RotateCcw className="h-3.5 w-3.5" /> Recover {activeIncident.likely_source_session}
                    </Button>
                  )}
                </div>
              </div>

              {/* Side-by-side Original Decoy vs Intercepted Data when decoy matched */}
              {decoyEvidence && (
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  <div className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs">
                    <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500">
                      Original Decoy ({decoyEvidence.session_id})
                    </div>
                    <div className="mt-1 font-mono font-semibold text-teal">{decoyEvidence.original_decoy}</div>
                  </div>
                  <div className="rounded-md border border-red-200 bg-red-50/70 p-3 text-xs">
                    <div className="text-[10px] font-bold uppercase tracking-wider text-red-700">
                      Intercepted Outgoing Data
                    </div>
                    <div className="mt-1 font-mono font-semibold text-red-800">{decoyEvidence.detected_message}</div>
                  </div>
                </div>
              )}
            </>
          )}
        </CardContent>
      </Card>

      {/* 2. Width-Fitted Horizontal Provenance Diagram */}
      <Card>
        <CardHeader>
          <CardTitle>Horizontal Provenance Flow</CardTitle>
          <div className="flex items-center gap-3 text-xs">
            <span className="flex items-center gap-1.5 font-medium text-red-700">
              <span className="h-2.5 w-2.5 rounded-full bg-red-600" /> Affected Path
            </span>
            <span className="flex items-center gap-1.5 font-medium text-emerald-700">
              <span className="h-2.5 w-2.5 rounded-full bg-emerald-600" /> Safe Workflows
            </span>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          {activeIncident ? (
            <div className="rounded-md border border-red-200 bg-red-50/70 p-3">
              <div className="mb-2 text-[11px] font-bold uppercase tracking-wider text-red-700">
                Affected Path — {activeIncident.category} ({activeIncident.incident_id})
              </div>
              <div
                className={cn(
                  "grid grid-cols-1 gap-2 text-xs",
                  provenanceSteps.length === 5 ? "md:grid-cols-5" : "md:grid-cols-4"
                )}
              >
                {provenanceSteps.map((step, idx) => (
                  <div key={step.label} className="flex min-w-0 items-center gap-1.5">
                    <div
                      className={cn(
                        "min-w-0 flex-1 rounded border px-2.5 py-1.5",
                        step.danger
                          ? "border-red-500 bg-red-600 text-white"
                          : "border-red-300 bg-white text-slate-900"
                      )}
                    >
                      <div className={cn("text-[10px]", step.danger ? "text-red-100" : "text-slate-500")}>
                        {step.label}
                      </div>
                      <div className="[overflow-wrap:anywhere] font-mono text-[11px] font-semibold leading-snug">
                        {step.value}
                      </div>
                    </div>
                    {idx < provenanceSteps.length - 1 && (
                      <ArrowRight className="hidden h-3.5 w-3.5 shrink-0 text-red-500 md:block" />
                    )}
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-500">
              No compromised paths detected in the current environment.
            </div>
          )}

          <div className="rounded-md border border-emerald-200 bg-emerald-50/70 p-3">
            <div className="mb-2 text-[11px] font-bold uppercase tracking-wider text-emerald-800">
              Safe Workflows (Operating Normally)
            </div>
            <div className="space-y-2">
              {appState.sessions
                .filter((s) => s.status !== "ISOLATED")
                .map((sess) => {
                  const lastAllow = safeEvents.find((e) => e.session_id === sess.session_id);
                  return (
                    <div key={sess.session_id} className="grid grid-cols-1 items-center gap-2 text-xs md:grid-cols-12">
                      <div className="rounded border border-emerald-300 bg-white px-2.5 py-1 md:col-span-4">
                        <span className="font-semibold text-slate-900">{sess.agent_name}</span>{" "}
                        <span className="font-mono text-slate-500">({sess.session_id})</span>
                      </div>
                      <div className="flex items-center gap-2 md:col-span-6">
                        <ArrowRight className="hidden h-3.5 w-3.5 shrink-0 text-emerald-600 md:block" />
                        <div className="min-w-0 flex-1 break-all rounded border border-emerald-300 bg-white px-2.5 py-1 font-mono text-slate-700">
                          {lastAllow ? `${lastAllow.tool_name} → ${lastAllow.destination}` : sess.task_title}
                        </div>
                      </div>
                      <div className="flex items-center gap-2 md:col-span-2 md:justify-end">
                        <ArrowRight className="hidden h-3.5 w-3.5 shrink-0 text-emerald-600 md:block" />
                        <Badge className={decisionStyle("ALLOW")}>
                          <CheckCircle2 className="h-3 w-3" /> {sess.status}
                        </Badge>
                      </div>
                    </div>
                  );
                })}
            </div>
          </div>
        </CardContent>
      </Card>

      {/* 3. Simplified Decoy Detection Explanation */}
      <Card>
        <CardHeader>
          <CardTitle>Decoy Detection Example</CardTitle>
          <Badge className="border-slate-200 bg-slate-100 text-slate-700">
            Identifies likely originating session, not attacker identity
          </Badge>
        </CardHeader>
        <CardContent className="space-y-3 text-xs">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
              <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Original Decoy (FIN-002)</div>
              <div className="mt-1 font-mono font-semibold text-teal">"Project Orion received ₹49.36 crore."</div>
            </div>
            <div className="rounded-md border border-red-200 bg-red-50/70 p-3">
              <div className="text-[10px] font-bold uppercase tracking-wider text-red-700">Intercepted Message</div>
              <div className="mt-1 font-mono font-semibold text-red-800">"Orion was allocated 493.6 million rupees."</div>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <div className="rounded-md border border-slate-200 bg-white p-3">
              <div className="font-semibold text-slate-900">1. Currency Normalization</div>
              <p className="mt-1 text-slate-600">Converts ₹49.36 crore and 493.6 million rupees to 493.6M INR.</p>
            </div>
            <div className="rounded-md border border-slate-200 bg-white p-3">
              <div className="font-semibold text-slate-900">2. Entity Matching</div>
              <p className="mt-1 text-slate-600">Matches entity "Orion" to Finance session FIN-002.</p>
            </div>
            <div className="rounded-md border border-slate-200 bg-white p-3">
              <div className="font-semibold text-slate-900">3. Text Similarity vs Heuristic Score</div>
              <p className="mt-1 text-slate-600">Reports text similarity separately from the combined heuristic match score.</p>
            </div>
          </div>

          <div className="rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900">
            <strong>Three Detection Paths:</strong> (1) <strong>Data Decoys</strong> catch leaked synthetic text/figures, (2) <strong>Decoy Tool Traps</strong> catch unauthorized honey-tool calls (e.g. <span className="font-mono">export_legacy_payroll_dump</span>), and (3) <strong>Policy-Only Enforcement</strong> blocks unauthorized transfers even when no decoy triggers
            {noDecoyBlocks.length > 0 ? ` (${noDecoyBlocks.length} non-data-decoy block(s) recorded).` : "."}
          </div>
        </CardContent>
      </Card>

      {/* 4. Expandable Technical Details */}
      <div className="space-y-2">
        <details className="rounded-lg border border-slate-200 bg-white shadow-sm">
          <summary className="cursor-pointer px-4 py-3 text-xs font-semibold text-slate-800 hover:bg-slate-50">
            Technical Details: Interactive Decoy Tester &amp; Session Decoys ({appState.decoys.length})
          </summary>
          <div className="grid grid-cols-1 gap-4 border-t border-slate-200 p-4 text-xs lg:grid-cols-2">
            <div className="space-y-2.5">
              <div className="font-semibold text-slate-800">Test Rephrased Text Against Decoys</div>
              <div className="flex flex-wrap gap-1.5">
                {PRESETS.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    onClick={() => {
                      setTestText(p.text);
                      runInspect(p.text);
                    }}
                    className="rounded border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] text-slate-700 hover:border-teal hover:bg-white"
                  >
                    {p.label}
                  </button>
                ))}
              </div>
              <textarea
                rows={2}
                value={testText}
                onChange={(e) => setTestText(e.target.value)}
                className="w-full rounded-md border border-slate-300 p-2 font-mono text-xs text-slate-900"
              />
              <Button size="sm" onClick={() => runInspect()} disabled={inspecting}>
                <Fingerprint className="h-3.5 w-3.5" /> {inspecting ? "Analyzing..." : "Inspect Message"}
              </Button>

              {inspectRes && (
                <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
                  {inspectRes.best_match ? (
                    <div className="space-y-1">
                      <div className="font-semibold text-red-700">
                        Likely Source Session: {inspectRes.best_match.agent_name} ({inspectRes.best_match.session_id})
                      </div>
                      <div className="text-slate-700">
                        Text Similarity: <strong className="font-mono">{inspectRes.best_match.semantic_similarity.toFixed(3)}</strong> ·
                        Heuristic Score: <strong className="font-mono">{(inspectRes.best_match.heuristic_score ?? 0).toFixed(3)}</strong> ·
                        Currency Match: <strong>{inspectRes.best_match.numeric_match ? "Yes" : "No"}</strong> ·
                        Entity Match: <strong>{inspectRes.best_match.entity_match ? "Yes" : "No"}</strong>
                      </div>
                      <div className="text-[11px] text-slate-600">{inspectRes.best_match.reasons.join(" · ")}</div>
                    </div>
                  ) : (
                    <div className="text-emerald-700">No decoy matched. Policy and taint rules still apply.</div>
                  )}
                </div>
              )}
            </div>

            <div className="space-y-2">
              <div className="font-semibold text-slate-800">Active Session Decoys</div>
              <div className="max-h-60 space-y-1.5 overflow-y-auto">
                {appState.decoys.map((d) => (
                  <div key={d.decoy_id} className="flex items-center justify-between gap-2 rounded border border-slate-200 bg-slate-50 px-2.5 py-2">
                    <div className="min-w-0">
                      <div className="font-mono font-semibold text-slate-900">{d.display_value}</div>
                      <div className="truncate text-[11px] text-slate-600">{d.original_text}</div>
                    </div>
                    <Badge className={d.triggered_count > 0 ? statusStyle("TRIGGERED") : statusStyle("ARMED")}>
                      {d.session_id} · {d.triggered_count > 0 ? `HIT ×${d.triggered_count}` : "ARMED"}
                    </Badge>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </details>

        <details className="rounded-lg border border-slate-200 bg-white shadow-sm">
          <summary className="cursor-pointer px-4 py-3 text-xs font-semibold text-slate-800 hover:bg-slate-50">
            Technical Details: NetworkX Provenance Graph &amp; Forensic Evidence ({appState.provenance.stats.node_count} nodes, {appState.provenance.stats.edge_count} edges)
          </summary>
          <div className="space-y-3 border-t border-slate-200 p-4 text-xs">
            {activeIncident && (
              <pre className="max-h-56 overflow-auto rounded border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-800">
                {JSON.stringify(activeIncident.evidence, null, 2)}
              </pre>
            )}
            <div className="break-words text-[11px] text-slate-600">
              Provenance Edges ({appState.provenance.edges.length}):{" "}
              {appState.provenance.edges.slice(0, 12).map((e) => `${e.source} -[${e.label}]-> ${e.target}`).join(" | ")}
            </div>
          </div>
        </details>

        <details className="rounded-lg border border-slate-200 bg-white shadow-sm">
          <summary className="cursor-pointer px-4 py-3 text-xs font-semibold text-slate-800 hover:bg-slate-50">
            Technical Details: Tamper-Evident Audit Trail ({logs.length} recent records)
          </summary>
          <div className="space-y-3 border-t border-slate-200 p-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              {integrity && (
                <div className={cn("flex items-center gap-1.5 font-semibold", integrity.intact ? "text-emerald-700" : "text-red-700")}>
                  {integrity.intact ? <ShieldCheck className="h-4 w-4" /> : <AlertOctagon className="h-4 w-4" />}
                  {integrity.intact
                    ? `Hash Chain Intact (${integrity.total_records} records)`
                    : `Tamper Detected (${integrity.broken_records.length} broken record)`}
                </div>
              )}
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="ghost" onClick={loadAudit}>Verify Chain</Button>
                <Button size="sm" variant="orange" onClick={simulateTamper}>Simulate Tamper</Button>
                <a href="/api/audit/export/csv" download className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50">
                  <Download className="h-3.5 w-3.5" /> CSV
                </a>
                <a href="/api/audit/export/json" download="agentshield_audit_logs.json" className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50">
                  <Download className="h-3.5 w-3.5" /> JSON
                </a>
              </div>
            </div>

            <div className="max-h-56 overflow-auto rounded border border-slate-200">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[10px] font-semibold uppercase text-slate-500">
                  <tr>
                    <th className="px-2.5 py-2">Time</th>
                    <th className="px-2.5 py-2">Event</th>
                    <th className="px-2.5 py-2">Session</th>
                    <th className="px-2.5 py-2">Action</th>
                    <th className="px-2.5 py-2">Outcome</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {logs.slice(0, 20).map((l) => (
                    <tr key={l.audit_id}>
                      <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-[11px] text-slate-500">{fmtTime(l.iso_time)}</td>
                      <td className="px-2.5 py-1.5 font-mono text-[11px] text-slate-800">{l.event_type}</td>
                      <td className="px-2.5 py-1.5 font-mono text-[11px] text-teal">{l.session_id || "—"}</td>
                      <td className="px-2.5 py-1.5 text-slate-700">{l.action}</td>
                      <td className="px-2.5 py-1.5 font-mono text-[11px]">{l.outcome}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </details>
      </div>
    </div>
  );
}
