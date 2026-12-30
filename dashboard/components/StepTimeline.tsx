"use client";

import Link from "next/link";
import clsx from "clsx";
import { ReactNode } from "react";
import { ActionBadge } from "@/components/ui";
import { AgentStep } from "@/lib/api";

function argsPreview(args: Record<string, unknown> | undefined): string {
  if (!args) return "";
  try {
    const text = JSON.stringify(args);
    return text.length > 140 ? `${text.slice(0, 140)}…` : text;
  } catch {
    return String(args);
  }
}

function badgeAction(step: AgentStep): string {
  if (step.human_decision === "denied") return "deny";
  if (step.final_action === "deny") return "deny";
  return step.final_action || "allow";
}

function plainActionLabel(step: AgentStep): string {
  if (step.plain?.action) return step.plain.action;
  if (step.human_decision === "denied" || step.final_action === "deny") return "Denied";
  if (step.final_action === "block" && step.executed) return "Ran, output withheld";
  return (step.final_action || "").toString();
}

export function StepTimeline({
  steps,
  testId = "step-timeline",
  renderExtra,
}: {
  steps: AgentStep[];
  testId?: string;
  renderExtra?: (step: AgentStep) => ReactNode;
}) {
  if (!steps.length) {
    return (
      <div
        data-testid={testId}
        className="rounded-lg border border-dashed border-slate-800 px-4 py-6 text-center text-sm text-slate-500"
      >
        No tool calls yet. When the agent acts, each step appears here with what AgentShield allowed, asked or blocked.
      </div>
    );
  }
  return (
    <ol data-testid={testId} className="space-y-3">
      {steps.map((step) => {
        const action = badgeAction(step);
        const ran = step.executed;
        const reason = step.plain?.reason || step.message || step.reason || "";
        const effect = step.plain?.effect || step.effect || "";
        const argText = argsPreview(step.arguments);
        return (
          <li
            key={`${step.index}-${step.tool}-${step.request_event_id || ""}`}
            data-testid={`step-${step.index}`}
            data-action={action}
            className={clsx(
              "relative rounded-xl border bg-slate-950/40 p-3 pl-4",
              action === "block" || action === "deny"
                ? "border-rose-500/30"
                : action === "ask"
                  ? "border-violet-500/30"
                  : action === "redact"
                    ? "border-amber-500/30"
                    : "border-slate-800",
            )}
          >
            <div className="flex flex-wrap items-center gap-2">
              <span className="flex h-5 w-5 items-center justify-center rounded-full bg-slate-800 text-[11px] font-semibold text-slate-300">
                {step.index}
              </span>
              <span className="mono text-sm font-semibold text-slate-100">{step.tool}</span>
              <span className="mono max-w-full truncate text-[11px] text-slate-500">{argText}</span>
              <span className="ml-auto flex items-center gap-1.5">
                {step.simulated && (
                  <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-amber-300">
                    Simulated
                  </span>
                )}
                {step.backend && (
                  <span className="rounded-full bg-slate-800 px-2 py-0.5 text-[10px] uppercase tracking-wide text-slate-400">
                    {step.backend}
                  </span>
                )}
                {action === "deny" ? (
                  <span className="inline-flex items-center rounded-full bg-rose-500/15 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide text-rose-300 ring-1 ring-rose-500/30">
                    denied
                  </span>
                ) : (
                  <ActionBadge action={action} />
                )}
              </span>
            </div>

            <div className="mt-2 grid gap-1 text-sm">
              <div className="flex flex-wrap items-baseline gap-2">
                <span
                  className={clsx(
                    "text-xs font-semibold uppercase tracking-wide",
                    action === "block" || action === "deny"
                      ? "text-rose-300"
                      : action === "ask"
                        ? "text-violet-300"
                        : action === "redact"
                          ? "text-amber-300"
                          : "text-emerald-300",
                  )}
                >
                  {plainActionLabel(step)}
                </span>
                <span className="text-[11px] text-slate-500">
                  {ran ? (step.plain?.action === "Ran, output withheld" ? "the tool ran; result withheld" : "the tool ran") : "nothing was executed"}
                  {step.human_decision ? ` · human ${step.human_decision}` : ""}
                </span>
              </div>
              {reason && <div className="text-slate-300">{reason}</div>}
              {effect && (
                <div className={clsx("text-xs", ran ? "text-cyan-200" : "text-slate-400")}>
                  <span className="text-slate-500">Real effect: </span>
                  {effect}
                </div>
              )}
              {step.tool_error && (
                <div className="rounded border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-xs text-rose-200">
                  Tool error: {step.tool_error}
                </div>
              )}
            </div>

            <details className="mt-2 text-xs text-slate-400">
              <summary className="cursor-pointer select-none text-[11px] text-slate-500 hover:text-slate-300">
                Show details
              </summary>
              <div className="mt-2 space-y-2 rounded-lg bg-slate-950/70 p-2.5">
                <div className="grid gap-1 sm:grid-cols-2">
                  <div>
                    <span className="text-slate-500">Request decision: </span>
                    <span className="mono text-slate-300">{step.action || "—"}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Final action: </span>
                    <span className="mono text-slate-300">{step.final_action}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Backend: </span>
                    <span className="mono text-slate-300">{step.backend || "—"}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Executed: </span>
                    <span className="mono text-slate-300">{String(step.executed)}</span>
                  </div>
                  {step.provider && (
                    <div>
                      <span className="text-slate-500">Model: </span>
                      <span className="mono text-slate-300">
                        {step.provider} / {step.model || "?"}
                      </span>
                    </div>
                  )}
                </div>
                {step.reason && (
                  <div>
                    <div className="mb-0.5 text-slate-500">Decision explanation</div>
                    <div className="mono break-words text-[11px] text-slate-400">{step.reason}</div>
                  </div>
                )}
                {step.response_reason && (
                  <div>
                    <div className="mb-0.5 text-slate-500">Tool-result inspection ({step.response_action})</div>
                    <div className="mono break-words text-[11px] text-slate-400">{step.response_reason}</div>
                  </div>
                )}
                <div className="flex flex-wrap gap-3 text-[11px]">
                  {step.request_event_id && (
                    <Link href={`/incidents/${step.request_event_id}`} className="text-cyan-300 hover:underline">
                      Request event →
                    </Link>
                  )}
                  {step.response_event_id && (
                    <Link href={`/incidents/${step.response_event_id}`} className="text-cyan-300 hover:underline">
                      Result event →
                    </Link>
                  )}
                  {step.approval_id && <span className="text-slate-500">Approval: {step.approval_id}</span>}
                </div>
                {step.output_preview && (
                  <div>
                    <div className="mb-0.5 text-slate-500">Tool output delivered to the agent</div>
                    <pre className="thin-scroll max-h-48 overflow-auto whitespace-pre-wrap break-words rounded bg-slate-900/80 p-2 text-[11px] text-slate-300">
                      {step.output_preview}
                    </pre>
                  </div>
                )}
                {step.llm_raw && (
                  <div>
                    <div className="mb-0.5 text-slate-500">Raw model reply for this step</div>
                    <pre className="thin-scroll max-h-40 overflow-auto whitespace-pre-wrap break-words rounded bg-slate-900/80 p-2 text-[11px] text-slate-400">
                      {step.llm_raw}
                    </pre>
                  </div>
                )}
              </div>
            </details>
            {renderExtra?.(step)}
          </li>
        );
      })}
    </ol>
  );
}
