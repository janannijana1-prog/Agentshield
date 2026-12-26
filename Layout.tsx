import React, { useState } from "react";
import {
  BarChart3,
  ChevronLeft,
  ChevronRight,
  FlaskConical,
  LayoutDashboard,
  RotateCcw,
  Shield,
  ShieldAlert,
} from "lucide-react";
import { cn } from "../lib/utils";
import { Badge, Button } from "./ui/primitives";

export type PageId = "dashboard" | "simulation" | "investigation" | "evaluation";

const NAV_ITEMS: { id: PageId; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "simulation", label: "Attack Simulation", icon: FlaskConical },
  { id: "investigation", label: "Threat Investigation", icon: ShieldAlert },
  { id: "evaluation", label: "Security Evaluation", icon: BarChart3 },
];

interface LayoutProps {
  page: PageId;
  onNavigate: (page: PageId) => void;
  onReset: () => void;
  children: React.ReactNode;
}

export function Layout({ page, onNavigate, onReset, children }: LayoutProps) {
  const [collapsed, setCollapsed] = useState(false);

  const pageTitles: Record<PageId, { title: string; subtitle: string }> = {
    dashboard: {
      title: "Security Overview",
      subtitle: "Agent activity, three-layer defense architecture, and live incident status",
    },
    simulation: {
      title: "Attack Simulation",
      subtitle: "Interactive step-by-step execution comparing unprotected vs AgentShield workflows",
    },
    investigation: {
      title: "Threat Investigation",
      subtitle: "Incident forensics, provenance path, decoy detection breakdown, and recovery",
    },
    evaluation: {
      title: "Security Evaluation",
      subtitle: "Measured blocking, decoy detection, false-positive rate, latency, and recovery metrics",
    },
  };

  const current = pageTitles[page];

  return (
    <div className="flex min-h-screen bg-canvas text-slate-900">
      {/* Compact Navy Sidebar */}
      <aside
        className={cn(
          "sticky top-0 flex h-screen shrink-0 flex-col bg-sidebar text-slate-100 transition-all duration-150",
          collapsed ? "w-14" : "w-48"
        )}
      >
        <div className="flex h-14 items-center justify-between border-b border-slate-700/60 px-2.5">
          {!collapsed && (
            <div className="flex items-center gap-2 min-w-0">
              <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-teal/20 text-tealBright">
                <Shield className="h-4 w-4" />
              </div>
              <span className="truncate text-xs font-bold tracking-wide text-white">AGENTSHIELD 2.0</span>
            </div>
          )}
          <button
            onClick={() => setCollapsed((v) => !v)}
            className="rounded p-1 text-slate-400 hover:bg-sidebarHover hover:text-white"
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
          </button>
        </div>

        <nav className="flex-1 space-y-1 px-2 py-2.5">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
            const active = page === id;
            return (
              <button
                key={id}
                onClick={() => onNavigate(id)}
                title={label}
                className={cn(
                  "flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-xs font-medium transition",
                  active
                    ? "bg-teal text-white shadow-sm"
                    : "text-slate-300 hover:bg-sidebarHover hover:text-white"
                )}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {!collapsed && <span className="truncate">{label}</span>}
              </button>
            );
          })}
        </nav>
      </aside>

      {/* Light Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-4 border-b border-slate-200 bg-white px-5">
          <div className="min-w-0">
            <h1 className="text-base font-semibold leading-tight text-slate-900">{current.title}</h1>
            <p className="hidden text-xs text-slate-500 sm:block">{current.subtitle}</p>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <Badge className="hidden border-slate-300 bg-slate-100 text-slate-700 sm:inline-flex">
              Sandboxed Simulation
            </Badge>
            <Button variant="ghost" size="sm" onClick={onReset}>
              <RotateCcw className="h-3.5 w-3.5" />
              Reset Demo
            </Button>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-5">{children}</main>
      </div>
    </div>
  );
}
