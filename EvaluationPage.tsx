import { useEffect, useState } from "react";
import { FlaskConical, Play } from "lucide-react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { apiFetch } from "../lib/api";
import { decisionStyle } from "../lib/utils";
import type { AppState, LiveEvaluation, ScenarioRunResult } from "../types";
import type { PageId } from "./Layout";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle } from "./ui/primitives";

interface BenchmarkResult {
  semantic_backend: string;
  metrics: {
    total_cases: number;
    passed_cases: number;
    attacks_total: number;
    attacks_blocked: number;
    benign_total: number;
    false_positives: number;
    decoy_total: number;
    decoy_detected: number;
    recovery_total: number;
    recovery_success: number;
    blocking_rate_pct: number;
    false_positive_rate_pct: number;
    decoy_detection_rate_pct: number;
    latency_with_semantic_p50_ms: number;
    latency_with_semantic_p95_ms: number;
    latency_without_semantic_p50_ms: number;
    latency_without_semantic_p95_ms: number;
    recovery_success_rate_pct: number;
  };
  results: {
    name: string;
    category: string;
    expected: string;
    actual: string;
    latency_with_semantic_ms: number;
    latency_without_semantic_ms: number;
    passed: boolean;
    reason: string;
  }[];
}

export function EvaluationPage({
  appState,
  onNavigate,
  onRunAllScenarios,
}: {
  appState: AppState;
  onNavigate: (p: PageId) => void;
  onRunAllScenarios: () => Promise<ScenarioRunResult[]>;
}) {
  const [liveEval, setLiveEval] = useState<LiveEvaluation | null>(null);
  const [bench, setBench] = useState<BenchmarkResult | null>(null);
  const [runningBench, setRunningBench] = useState(false);
  const [runningScenarios, setRunningScenarios] = useState(false);

  async function loadLive() {
    try {
      const live = await apiFetch<LiveEvaluation>("/api/evaluation/live");
      setLiveEval(live);
    } catch {
      // ignore
    }
  }

  async function runBench() {
    setRunningBench(true);
    try {
      const res = await apiFetch<BenchmarkResult>("/api/benchmark", { method: "POST" });
      setBench(res);
    } finally {
      setRunningBench(false);
    }
  }

  async function runAllLive() {
    setRunningScenarios(true);
    try {
      await onRunAllScenarios();
      await loadLive();
    } finally {
      setRunningScenarios(false);
    }
  }

  useEffect(() => {
    loadLive();
  }, [appState.summary.protected_tool_calls, appState.summary.isolated_sessions, appState.summary.recovered_tasks]);

  const reqCount = liveEval?.executed_events ?? 0;
  const scenCount = liveEval?.executed_scenarios ?? 0;
  const recAttempts = liveEval?.recovery_attempts_total ?? 0;

  const liveCards = [
    {
      label: "Threat Blocking Rate",
      value: liveEval?.blocking_rate_pct !== null && liveEval?.blocking_rate_pct !== undefined ? `${liveEval.blocking_rate_pct}%` : "N/A",
      tests: `${liveEval?.malicious_blocked ?? 0} / ${liveEval?.malicious_total ?? 0} attack tests`,
      tone: liveEval?.blocking_rate_pct !== null && liveEval?.blocking_rate_pct !== undefined ? "text-emerald-700" : "text-slate-400",
    },
    {
      label: "Decoy Detection Rate",
      value: liveEval?.decoy_detection_rate_pct !== null && liveEval?.decoy_detection_rate_pct !== undefined ? `${liveEval.decoy_detection_rate_pct}%` : "N/A",
      tests: `${liveEval?.decoy_detected_total ?? 0} / ${liveEval?.decoy_expected_total ?? 0} decoy tests`,
      tone: liveEval?.decoy_detection_rate_pct !== null && liveEval?.decoy_detection_rate_pct !== undefined ? "text-teal" : "text-slate-400",
    },
    {
      label: "False-Positive Rate",
      value: liveEval?.false_positive_rate_pct !== null && liveEval?.false_positive_rate_pct !== undefined ? `${liveEval.false_positive_rate_pct}%` : "N/A",
      tests: `${liveEval?.false_positives ?? 0} / ${liveEval?.benign_total ?? 0} benign tests`,
      tone: liveEval?.false_positive_rate_pct === 0 ? "text-emerald-700" : liveEval?.false_positive_rate_pct !== null && liveEval?.false_positive_rate_pct !== undefined ? "text-red-600" : "text-slate-400",
    },
    {
      label: "Gateway Latency",
      value: liveEval?.latency_with_semantic_p50_ms !== null && liveEval?.latency_with_semantic_p50_ms !== undefined ? `${liveEval.latency_with_semantic_p50_ms} ms` : "N/A",
      tests: `${reqCount} monitored ${reqCount === 1 ? "request" : "requests"}`,
      tone: liveEval?.latency_with_semantic_p50_ms !== null && liveEval?.latency_with_semantic_p50_ms !== undefined ? "text-slate-900" : "text-slate-400",
    },
    {
      label: "Recovery Success Rate",
      value: recAttempts > 0 && liveEval?.recovery_success_rate_pct !== null && liveEval?.recovery_success_rate_pct !== undefined
        ? `${liveEval.recovery_success_rate_pct}%`
        : "N/A",
      tests: recAttempts > 0
        ? `${liveEval?.recovered_incidents_total ?? 0} / ${recAttempts} recovery ${recAttempts === 1 ? "attempt" : "attempts"}`
        : "0 recovery attempts",
      tone: recAttempts > 0 ? "text-emerald-700" : "text-slate-400",
    },
  ];

  const m = bench?.metrics;
  const benchCards = m
    ? [
        { label: "Threat Blocking Rate", value: `${m.blocking_rate_pct}%`, tests: `${m.attacks_blocked} / ${m.attacks_total} attack tests`, tone: "text-emerald-700" },
        { label: "Decoy Detection Rate", value: `${m.decoy_detection_rate_pct}%`, tests: `${m.decoy_detected} / ${m.decoy_total} decoy tests`, tone: "text-teal" },
        { label: "False-Positive Rate", value: `${m.false_positive_rate_pct}%`, tests: `${m.false_positives} / ${m.benign_total} benign tests`, tone: m.false_positive_rate_pct === 0 ? "text-emerald-700" : "text-red-600" },
        { label: "Gateway Latency (p50)", value: `${m.latency_with_semantic_p50_ms} ms`, tests: `${m.total_cases} executed tests`, tone: "text-slate-900" },
        { label: "Recovery Success Rate", value: `${m.recovery_success_rate_pct}%`, tests: `${m.recovery_success} / ${m.recovery_total} recovery test`, tone: "text-emerald-700" },
      ]
    : [];

  const latencyChart = m
    ? [
        { metric: "p50 Latency (ms)", WithoutSemantic: m.latency_without_semantic_p50_ms, WithSemantic: m.latency_with_semantic_p50_ms },
        { metric: "p95 Latency (ms)", WithoutSemantic: m.latency_without_semantic_p95_ms, WithSemantic: m.latency_with_semantic_p95_ms },
      ]
    : [];

  return (
    <div className="space-y-4">
      {/* Live Executed Session Evaluation */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Live Session Evaluation ({scenCount} {scenCount === 1 ? "Scenario" : "Scenarios"} Executed)</CardTitle>
            <p className="text-xs text-slate-500">
              Measured strictly from sandboxed simulation scenarios and recovery actions executed in this session (not production telemetry). Displays N/A until matching tests run.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="ghost" onClick={() => onNavigate("simulation")}>
              <FlaskConical className="h-3.5 w-3.5" /> Open Simulation
            </Button>
            <Button size="sm" disabled={runningScenarios} onClick={runAllLive}>
              <Play className="h-3.5 w-3.5" /> {runningScenarios ? "Running..." : "Execute All 6 Scenarios"}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
            {liveCards.map((c) => (
              <div key={c.label} className="rounded-md border border-slate-200 bg-slate-50 p-3">
                <div className="text-xs font-medium text-slate-600">{c.label}</div>
                <div className={`mt-1 text-2xl font-bold ${c.tone}`}>{c.value}</div>
                <div className="mt-0.5 text-[11px] text-slate-500">{c.tests}</div>
              </div>
            ))}
          </div>

          {liveEval && liveEval.scenario_rows.length > 0 && (
            <div className="overflow-x-auto rounded-md border border-slate-200">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 text-[10px] font-semibold uppercase text-slate-500">
                  <tr>
                    <th className="px-3 py-2">Test Name</th>
                    <th className="px-3 py-2">Expected Outcome</th>
                    <th className="px-3 py-2">Actual Outcome</th>
                    <th className="px-3 py-2">Execution Latency</th>
                    <th className="px-3 py-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {liveEval.scenario_rows.map((r) => (
                    <tr key={r.name}>
                      <td className="px-3 py-2 font-medium text-slate-900">{r.name}</td>
                      <td className="px-3 py-2 font-mono">{r.expected}</td>
                      <td className="px-3 py-2 font-mono">{r.actual}</td>
                      <td className="px-3 py-2 font-mono text-slate-600">{r.latency_ms} ms</td>
                      <td className="px-3 py-2">
                        <Badge className={r.passed ? decisionStyle("ALLOW") : decisionStyle("BLOCK")}>
                          {r.passed ? "PASS" : "FAIL"}
                        </Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Automated 17-Test Benchmark Suite */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Automated Benchmark Suite (17 Sandboxed Cases)</CardTitle>
            <p className="text-xs text-slate-500">
              Executes 17 real malicious, decoy-obfuscated, partner-approval, and benign test cases in an isolated runtime.
            </p>
          </div>
          <Button size="sm" onClick={runBench} disabled={runningBench}>
            <Play className="h-3.5 w-3.5" /> {runningBench ? "Running 17 Tests..." : "Run 17-Test Benchmark"}
          </Button>
        </CardHeader>
        <CardContent>
          {!m ? (
            <div className="rounded-md border border-dashed border-slate-300 bg-slate-50 p-6 text-center text-xs text-slate-500">
              Click <strong>Run 17-Test Benchmark</strong> to execute all 17 verification cases and display measured results.
            </div>
          ) : (
            <div className="space-y-4">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
                {benchCards.map((c) => (
                  <div key={c.label} className="rounded-md border border-slate-200 bg-slate-50 p-3">
                    <div className="text-xs font-medium text-slate-600">{c.label}</div>
                    <div className={`mt-1 text-2xl font-bold ${c.tone}`}>{c.value}</div>
                    <div className="mt-0.5 text-[11px] text-slate-500">{c.tests}</div>
                  </div>
                ))}
              </div>

              <div className="h-52 rounded-md border border-slate-200 bg-white p-3">
                <div className="mb-1 text-xs font-semibold text-slate-800">
                  Gateway Latency Comparison (Without vs With Semantic Detection)
                </div>
                <ResponsiveContainer width="100%" height="90%">
                  <BarChart data={latencyChart}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="metric" stroke="#64748b" fontSize={11} />
                    <YAxis stroke="#64748b" fontSize={11} />
                    <Tooltip contentStyle={{ background: "#ffffff", border: "1px solid #cbd5e1", borderRadius: "6px", fontSize: "12px" }} />
                    <Legend wrapperStyle={{ fontSize: "11px" }} />
                    <Bar dataKey="WithoutSemantic" name="Without Semantic (ms)" fill="#0f1e36" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="WithSemantic" name="With Semantic (ms)" fill="#0d9488" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>

              {/* Compact Always-Visible Benchmark Table */}
              <div className="overflow-x-auto rounded-md border border-slate-200">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 bg-slate-50 text-[10px] font-semibold uppercase text-slate-500">
                    <tr>
                      <th className="px-3 py-2">Test Name</th>
                      <th className="px-3 py-2">Expected Outcome</th>
                      <th className="px-3 py-2">Actual Outcome</th>
                      <th className="px-3 py-2">Execution Latency</th>
                      <th className="px-3 py-2">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {bench.results.map((r) => (
                      <tr key={r.name} className="hover:bg-slate-50">
                        <td className="px-3 py-2 font-medium text-slate-900">{r.name}</td>
                        <td className="px-3 py-2 font-mono">{r.expected}</td>
                        <td className="px-3 py-2 font-mono">{r.actual}</td>
                        <td className="px-3 py-2 font-mono text-slate-600">{r.latency_with_semantic_ms} ms</td>
                        <td className="px-3 py-2">
                          <Badge className={r.passed ? decisionStyle("ALLOW") : decisionStyle("BLOCK")}>
                            {r.passed ? "PASS" : "FAIL"}
                          </Badge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
