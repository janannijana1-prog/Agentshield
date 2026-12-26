import type { ClassValue } from "clsx";
import { clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function fmtTime(iso?: string | null) {
  if (!iso) return "—";
  return iso.replace("T", " ").replace("Z", "").slice(11, 19);
}

export function decisionStyle(decision: string) {
  const d = decision?.toUpperCase();
  if (d === "ALLOW") return "bg-emerald-50 text-emerald-700 border-emerald-200";
  if (d === "HOLD") return "bg-orange-50 text-orange-700 border-orange-200";
  if (d === "BLOCK") return "bg-red-50 text-red-700 border-red-200";
  return "bg-slate-100 text-slate-700 border-slate-200";
}

export function statusStyle(status: string) {
  const s = status?.toUpperCase();
  if (s === "ACTIVE" || s === "RECOVERED" || s === "OK") return "bg-emerald-50 text-emerald-700 border-emerald-200";
  if (s === "PAUSED" || s === "HOLD" || s === "PENDING" || s === "ARMED") return "bg-orange-50 text-orange-700 border-orange-200";
  if (s === "ISOLATED" || s === "TRIGGERED" || s === "COMPROMISED" || s === "CRITICAL" || s === "HIGH") {
    return "bg-red-50 text-red-700 border-red-200";
  }
  return "bg-slate-100 text-slate-700 border-slate-200";
}

export function classTagStyle(cls: string) {
  const c = cls?.toUpperCase();
  if (c === "RESTRICTED" || c === "DECOY") return "bg-red-50 text-red-700 border-red-200";
  if (c === "CONFIDENTIAL" || c === "UNTRUSTED_INPUT") return "bg-orange-50 text-orange-700 border-orange-200";
  if (c === "INTERNAL") return "bg-sky-50 text-sky-700 border-sky-200";
  return "bg-slate-100 text-slate-700 border-slate-200";
}
