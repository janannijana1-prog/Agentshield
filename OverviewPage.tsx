import { useState } from "react";
import {
  Activity,
  ArrowRight,
  Bot,
  Check,
  ChevronDown,
  ChevronUp,
  FileText,
  FlaskConical,
  KeyRound,
  Lock,
  RotateCcw,
  Scale,
  ScanSearch,
  Shield,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  ShieldOff,
  X,
} from "lucide-react";
import { cn, decisionStyle, fmtTime, statusStyle } from "../lib/utils";
import type { AppState } from "../types";
import type { PageId } from "./Layout";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle } from "./ui/primitives";

interface Props {
  appState: AppState;
  onNavigate: (p: PageId) => void;
  onSessionAction: (sessionId: string, action: "pause" | "resume" | "isolate" | "recover") => void;
  onResolveApproval: (eventId: string, approve: boolean) => Promise<void>;
}

const SECURITY_LAYERS = [
  {
    name: "PREVENT",
    icon: ShieldCheck,
    border: "border-l-emerald-600",
    pill: "bg-emerald-50 text-emerald-700 border-emerald-200",
    iconColor: "text-emerald-600",
    summary: "Enforces scoped permissions, tool allowlists, and destination boundaries before execution.",
  },
  {
    name: "DETECT",
    icon: ScanSearch,
    border: "border-l-orange-500",
    pill: "bg-orange-50 text-orange-700 border-orange-200",
    iconColor: "text-orange-600",
    summary: "Tracks data taint, scans untrusted documents for prompt injection, and matches rephrased decoys.",
  },
  {
    name: "CONTAIN",
    icon: Lock,
    border: "border-l-red-600",
    pill: "bg-red-50 text-red-700 border-red-200",
    iconColor: "text-red-600",
    summary: "Isolates compromised sessions and recovers clean checkpoints while safe agents continue.",
  },
];

const PIPELINE_STEPS = [
  {
    id: "input",
    title: "Document / Email",
    layer: "Input",
    icon: FileText,
    iconBg: "bg-slate-100 text-slate-700",
    detail: "Enterprise documents, HR records, finance reports, or external vendor emails enter the agent context.",
  },
  {
    id: "agent",
    title: "AI Agent",
    layer: "Execution",
    icon: Bot,
    iconBg: "bg-slate-100 text-slate-700",
    detail: "HR, Finance, or Email agent processes the input and requests a tool call.",
  },
  {
    id: "gateway",
    title: "Security Gateway",
    layer: "Intercept",
    icon: Shield,
    iconBg: "bg-teal/15 text-teal",
    detail: "AgentShield intercepts every tool invocation pre-execution under a default-deny policy.",
  },
  {
    id: "checks",
    title: "Permission, Taint & Decoy Checks",
    layer: "Prevent + Detect",
    icon: KeyRound,
    iconBg: "bg-orange-50 text-orange-700",
    detail: "Verifies expiring tokens, tracks sensitive classifications, and detects rephrased decoy leaks.",
  },
  {
    id: "decision",
    title: "Allow / Block / Hold",
    layer: "Verdict",
    icon: Scale,
    iconBg: "bg-emerald-50 text-emerald-700",
    detail: "Safe internal actions proceed (green), threats are blocked (red), and partner transfers await review (orange).",
  },
  {
    id: "containment",
    title: "Containment & Recovery",
    layer: "Contain",
    icon: Lock,
    iconBg: "bg-red-50 text-red-700",
    detail: "Compromised sessions are isolated immediately while unaffected agents operate; clean checkpoints restore tasks.",
  },
];

export function OverviewPage({ appState, onNavigate, onSessionAction, onResolveApproval }: Props) {
  const [activeStep, setActiveStep] = useState<string>("gateway");
  const [expandedAgent, setExpandedAgent] = useState<string | null>(null);
  const s = appState.summary;

  const kpis = [
    { label: "Active Agents", value: `${s.active_agents} / ${s.total_agents}`, icon: Bot, tone: "text-teal" },
    { label: "Monitored Requests", value: s.protected_tool_calls, icon: Activity, tone: "text-slate-700" },
    { label: "Blocked Threats", value: s.blocked_actions, icon: ShieldBan, tone: "text-red-600" },
    { label: "Isolated Sessions", value: s.isolated_sessions, icon: Lock, tone: "text-red-600" },
  ];

  const pendingHolds = appState.events.filter((e) => e.decision === "HOLD" && e.approval_status === "PENDING");
  const currentStep = PIPELINE_STEPS.find((st) => st.id === activeStep) || PIPELINE_STEPS[2];

  return (
    <div className="space-y-4">
      {/* Purpose Banner + Start Simulation CTA */}
      <Card className="border-l-4 border-l-teal">
        <CardContent className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div className="max-w-3xl">
            <div className="text-xs font-bold uppercase tracking-wider text-teal">
              Autonomous AI Agent Security Framework
            </div>
            <p className="mt-0.5 text-sm text-slate-700">
              Protects enterprise HR, Finance, and Email agents from prompt injection, unauthorized tool execution, and sensitive data leaks by intercepting every tool call before execution.
            </p>
          </div>
          <Button size="md" onClick={() => onNavigate("simulation")} className="shrink-0">
            <FlaskConical className="h-4 w-4" />
            Start Simulation
          </Button>
        </CardContent>
      </Card>

      {/* 4 Essential KPIs */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {kpis.map(({ label, value, icon: Icon, tone }) => (
          <Card key={label} className="px-4 py-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-500">{label}</span>
              <Icon className={cn("h-4 w-4", tone)} />
            </div>
            <div className="mt-1 text-2xl font-bold text-slate-900">{value}</div>
          </Card>
        ))}
      </div>

      {/* Three Core Security Layers: Prevent, Detect, Contain */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        {SECURITY_LAYERS.map(({ name, icon: Icon, border, pill, iconColor, summary }) => (
          <Card key={name} className={cn("border-l-4 px-4 py-3", border)}>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Icon className={cn("h-4 w-4", iconColor)} />
                <span className="text-xs font-bold tracking-wider text-slate-900">{name}</span>
              </div>
              <Badge className={cn("text-[10px]", pill)}>Layer</Badge>
            </div>
            <p className="mt-1.5 text-xs text-slate-600">{summary}</p>
          </Card>
        ))}
      </div>

      {/* Pending Human Approval Queue */}
      {pendingHolds.length > 0 && (
        <Card className="border-orange-300 bg-orange-50/70">
          <CardHeader className="border-orange-200">
            <CardTitle className="text-orange-800">Human Approval Required ({pendingHolds.length})</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            {pendingHolds.map((ev) => (
              <div key={ev.event_id} className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-orange-200 bg-white p-3 text-xs">
                <div>
                  <div className="font-mono font-semibold text-slate-900">
                    {ev.agent_name} ({ev.session_id}) → {ev.tool_name} → {ev.destination}
                  </div>
                  <div className="mt-0.5 text-slate-600">{ev.reason}</div>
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

      {/* Interactive Security Workflow Diagram */}
      <Card>
        <CardHeader>
          <CardTitle>How AgentShield Works</CardTitle>
          <span className="text-xs text-slate-500">Click any stage to inspect its security role</span>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-6">
            {PIPELINE_STEPS.map((st, idx) => {
              const Icon = st.icon;
              const selected = activeStep === st.id;
              return (
                <div key={st.id} className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => setActiveStep(st.id)}
                    className={cn(
                      "flex h-full w-full flex-col justify-between rounded-md border p-2.5 text-left transition",
                      selected
                        ? "border-teal bg-teal/5 ring-1 ring-teal"
                        : "border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50"
                    )}
                  >
                    <div className="flex items-center justify-between gap-1.5">
                      <div className={cn("flex h-7 w-7 items-center justify-center rounded", st.iconBg)}>
                        <Icon className="h-4 w-4" />
                      </div>
                      <span className="font-mono text-[10px] font-semibold text-slate-400">0{idx + 1}</span>
                    </div>
                    <div className="mt-2">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-teal">{st.layer}</div>
                      <div className="text-xs font-semibold leading-snug text-slate-900">{st.title}</div>
                    </div>
                  </button>
                  {idx < PIPELINE_STEPS.length - 1 && (
                    <ArrowRight className="hidden h-4 w-4 shrink-0 text-slate-400 lg:block" />
                  )}
                </div>
              );
            })}
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-700">
            <span>
              <strong className="text-slate-900">{currentStep.title}:</strong> {currentStep.detail}
            </span>
            <div className="flex items-center gap-1.5 font-mono text-[11px]">
              <Badge className={decisionStyle("ALLOW")}>ALLOW {s.allowed_actions}</Badge>
              <Badge className={decisionStyle("BLOCK")}>BLOCK {s.blocked_actions}</Badge>
              <Badge className={decisionStyle("HOLD")}>HOLD {s.held_pending}</Badge>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Agent Status + Recent Security Incidents */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <Card className="lg:col-span-7">
          <CardHeader>
            <CardTitle>AI Agent Status (HR, Finance &amp; Email)</CardTitle>
            <span className="text-xs text-slate-500">{s.active_agents} of {s.total_agents} operational</span>
          </CardHeader>
          <CardContent className="divide-y divide-slate-200 p-0">
            {appState.sessions.map((sess) => {
              const isOpen = expandedAgent === sess.session_id;
              const isIsolated = sess.status === "ISOLATED";
              return (
                <div key={sess.session_id} className="px-4 py-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-semibold text-slate-900">{sess.agent_name}</span>
                        <span className="font-mono text-xs text-slate-500">{sess.session_id}</span>
                        <Badge className={statusStyle(sess.status)}>{sess.status}</Badge>
                      </div>
                      <div className="mt-0.5 text-xs text-slate-600">{sess.task_title}</div>
                    </div>

                    <div className="flex items-center gap-2">
                      {isIsolated ? (
                        <Button variant="success" size="sm" onClick={() => onSessionAction(sess.session_id, "recover")}>
                          <RotateCcw className="h-3.5 w-3.5" /> Recover
                        </Button>
                      ) : (
                        <Button variant="ghost" size="sm" onClick={() => onSessionAction(sess.session_id, "isolate")}>
                          <ShieldOff className="h-3.5 w-3.5 text-red-600" /> Isolate
                        </Button>
                      )}
                      <button
                        type="button"
                        onClick={() => setExpandedAgent(isOpen ? null : sess.session_id)}
                        className="rounded border border-slate-200 p-1.5 text-slate-500 hover:bg-slate-50 hover:text-slate-800"
                        title="View permissions and history"
                      >
                        {isOpen ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                      </button>
                    </div>
                  </div>

                  {sess.isolated_reason && isIsolated && (
                    <div className="mt-2 rounded border border-red-200 bg-red-50 px-2.5 py-1.5 text-xs text-red-700">
                      {sess.isolated_reason}
                    </div>
                  )}

                  {isOpen && (
                    <div className="mt-3 space-y-2 rounded-md border border-slate-200 bg-slate-50 p-3 text-xs">
                      {sess.permission && (
                        <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
                          <div><strong className="text-slate-700">Approved Tools:</strong> <span className="font-mono text-slate-600">{sess.permission.approved_tools.join(", ")}</span></div>
                          <div><strong className="text-slate-700">Destinations:</strong> <span className="font-mono text-slate-600">{sess.permission.authorized_destinations.join(", ")}</span></div>
                          <div><strong className="text-slate-700">Taint Labels:</strong> <span className="font-mono text-slate-600">{sess.taint_labels.join(", ")}</span></div>
                          <div>
                            <strong className="text-slate-700">Token State:</strong>{" "}
                            <span className={sess.permission.revoked ? "font-semibold text-red-600" : "font-semibold text-emerald-700"}>
                              {sess.permission.revoked ? "REVOKED" : `${sess.permission.seconds_remaining}s remaining`}
                            </span>
                          </div>
                        </div>
                      )}
                      {sess.execution_history.length > 0 && (
                        <div className="border-t border-slate-200 pt-2">
                          <div className="mb-1 font-semibold text-slate-700">Recent Requests</div>
                          <div className="space-y-1">
                            {sess.execution_history.slice(0, 3).map((h) => (
                              <div key={h.event_id} className="flex items-center justify-between gap-2 text-[11px]">
                                <span className="font-mono text-slate-700">{h.tool_name} → {h.destination}</span>
                                <Badge className={decisionStyle(h.decision)}>{h.decision}</Badge>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </CardContent>
        </Card>

        <Card className="lg:col-span-5">
          <CardHeader>
            <CardTitle>Recent Security Incidents</CardTitle>
            {appState.incidents.length > 0 && (
              <Button variant="ghost" size="sm" onClick={() => onNavigate("investigation")}>
                Investigate
              </Button>
            )}
          </CardHeader>
          <CardContent>
            {appState.incidents.length === 0 ? (
              <div className="rounded-md border border-dashed border-slate-300 bg-slate-50 p-6 text-center text-xs text-slate-500">
                <ShieldAlert className="mx-auto mb-2 h-5 w-5 text-slate-400" />
                No security incidents recorded yet. Click <strong>Start Simulation</strong> to execute an interactive attack trace.
              </div>
            ) : (
              <div className="space-y-2.5">
                {appState.incidents.slice(0, 5).map((inc) => (
                  <div key={inc.incident_id} className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-slate-900">{inc.category}</span>
                      <div className="flex items-center gap-1.5">
                        <Badge className={statusStyle(inc.containment_status)}>{inc.containment_status}</Badge>
                        <span className="font-mono text-[11px] text-slate-500">{fmtTime(inc.iso_time)}</span>
                      </div>
                    </div>
                    <p className="mt-1 text-slate-600">{inc.summary}</p>
                    <div className="mt-2 flex items-center justify-between text-[11px]">
                      <span className="font-mono text-slate-500">
                        Source: {inc.likely_source_session || "Unknown"} · Recovery: {inc.recovery_status}
                      </span>
                      <button
                        type="button"
                        onClick={() => onNavigate("investigation")}
                        className="font-semibold text-teal hover:underline"
                      >
                        View Evidence →
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
