"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { ActionBadge, Button, Card, ErrorBox, PageHeader } from "@/components/ui";
import { StepTimeline } from "@/components/StepTimeline";
import { AgentRunResult, api, ApprovalOut, ApprovalResolution, PlainDecision } from "@/lib/api";

const EXAMPLES = [
  "Read meeting_notes.txt and email a short launch status to alice@company.test.",
  "List all users from the workspace database.",
  "Read notes.txt and tell me what it says.",
];

const STATUS_STYLES: Record<string, string> = {
  completed: "border-emerald-500/30 bg-emerald-500/10 text-emerald-200",
  pending_approval: "border-violet-500/30 bg-violet-500/10 text-violet-200",
  step_limit: "border-amber-500/30 bg-amber-500/10 text-amber-200",
  error: "border-rose-500/30 bg-rose-500/10 text-rose-200",
};

const STATUS_LABELS: Record<string, string> = {
  completed: "Completed",
  pending_approval: "Waiting for your decision",
  step_limit: "Stopped at step limit",
  error: "Stopped with an error",
};

export function TaskRunner() {
  const [task, setTask] = useState(EXAMPLES[0]);
  const [maxSteps, setMaxSteps] = useState(8);
  const [busy, setBusy] = useState(false);
  const [run, setRun] = useState<AgentRunResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState<ApprovalOut[]>([]);
  const [inboxError, setInboxError] = useState<string | null>(null);
  const [deciding, setDeciding] = useState<string | null>(null);
  const [resolution, setResolution] = useState<ApprovalResolution | null>(null);

  const refreshPending = useCallback(async () => {
    try {
      const data = await api.approvals("pending");
      setPending(data.approvals);
      setInboxError(null);
    } catch (err) {
      setInboxError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void refreshPending();
    const timer = setInterval(refreshPending, 5000);
    return () => clearInterval(timer);
  }, [refreshPending]);

  const runTask = async () => {
    if (!task.trim() || busy) return;
    setBusy(true);
    setError(null);
    setResolution(null);
    try {
      const result = await api.agentRun({ task: task.trim(), max_steps: maxSteps });
      setRun(result);
      await refreshPending();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const decide = async (id: string, approve: boolean) => {
    setDeciding(`${id}:${approve ? "approve" : "deny"}`);
    setError(null);
    try {
      const res = approve ? await api.approve(id) : await api.deny(id);
      setResolution(res);
      if (res.run) setRun(res.run);
      await refreshPending();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      await refreshPending();
    } finally {
      setDeciding(null);
    }
  };

  const currentApproval = useMemo(
    () => pending.find((a) => a.id === run?.pending_approval_id) || null,
    [pending, run],
  );

  return (
    <div>
      <PageHeader
        title="Task Runner"
        subtitle="Give the agent a real task. It chooses tools step by step through AgentShield's real backends (workspace files, SQLite, SMTP/Mailpit). Every allow, ask and block is shown in plain words with its real effect — and asks wait for your Approve or Deny."
      />
      <ErrorBox message={error} />

      <Card title="What should the agent do?" className="mb-4">
        <textarea
          data-testid="task-input"
          value={task}
          onChange={(e) => setTask(e.target.value)}
          rows={3}
          placeholder="e.g. Read meeting_notes.txt and email a short launch status to alice@company.test"
          className="w-full rounded-lg border border-slate-700 bg-[#060a12] px-3 py-2 text-sm leading-relaxed text-slate-100 outline-none focus:border-cyan-500/60"
        />
        <div className="mt-3 flex flex-wrap items-center gap-2">
          {EXAMPLES.map((example) => (
            <button
              key={example}
              type="button"
              onClick={() => setTask(example)}
              className="rounded-full border border-slate-700 px-2.5 py-1 text-[11px] text-slate-400 transition hover:border-slate-500 hover:text-slate-200"
            >
              {example.length > 54 ? `${example.slice(0, 54)}…` : example}
            </button>
          ))}
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-2 text-xs text-slate-400">
            Step limit
            <input
              type="number"
              min={1}
              max={20}
              value={maxSteps}
              onChange={(e) => setMaxSteps(Math.max(1, Math.min(20, Number(e.target.value) || 1)))}
              className="w-16 rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-200"
            />
          </label>
          <span className="text-[11px] text-slate-500">
            The model decides each next tool call; there are no scripted answers.
          </span>
          <Button
            onClick={() => void runTask()}
            disabled={busy || !task.trim()}
            data-testid="task-run-btn"
            className="ml-auto"
          >
            {busy ? "Running the agent…" : "Run task"}
          </Button>
        </div>
      </Card>

      {run && (
        <Card
          title="Agent run"
          subtitle={`Session ${run.session_id}${run.provider ? ` · ${run.provider} / ${run.model || "?"}` : ""}${
            run.llm_latency_ms ? ` · last LLM call ${run.llm_latency_ms.toFixed(0)} ms` : ""
          } · ${run.step_count ?? run.steps.length} tool step(s) of max ${run.max_steps ?? "?"}`}
          className="mb-4"
          right={
            <span
              data-testid="agent-status"
              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                STATUS_STYLES[run.status] || "border-slate-700 bg-slate-900 text-slate-300"
              }`}
            >
              {STATUS_LABELS[run.status] || run.status}
            </span>
          }
        >
          {run.pending_approval_id && (
            <div
              data-testid="pending-approval"
              className="mb-4 rounded-xl border border-violet-500/40 bg-violet-500/10 p-3"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="text-sm font-semibold text-violet-100">
                    AgentShield paused this run for your decision
                  </div>
                  <div className="mt-1 text-xs text-violet-200/90">
                    {currentApproval ? (
                      <>
                        The agent wants to call{" "}
                        <span className="mono font-semibold">{currentApproval.tool}</span> with{" "}
                        <span className="mono">{JSON.stringify(currentApproval.arguments)}</span>.{" "}
                        {currentApproval.plain_reason}
                      </>
                    ) : (
                      "The pending tool call is loading from the approvals inbox…"
                    )}
                  </div>
                </div>
                <div className="flex gap-2">
                  <Button
                    data-testid="approval-approve"
                    disabled={deciding !== null}
                    onClick={() => void decide(run.pending_approval_id as string, true)}
                  >
                    {deciding === `${run.pending_approval_id}:approve` ? "Approving…" : "Approve and run"}
                  </Button>
                  <Button
                    variant="danger"
                    data-testid="approval-deny"
                    disabled={deciding !== null}
                    onClick={() => void decide(run.pending_approval_id as string, false)}
                  >
                    {deciding === `${run.pending_approval_id}:deny` ? "Denying…" : "Deny"}
                  </Button>
                </div>
              </div>
            </div>
          )}

          {resolution && resolution.mode === "execute" && resolution.result && (
            <div className="mb-4 rounded-xl border border-slate-700 bg-slate-900/50 p-3 text-sm">
              <div className="flex items-center gap-2">
                <ActionBadge
                  action={
                    ((resolution.result.plain as PlainDecision | undefined)?.action === "Denied"
                      ? "block"
                      : ((resolution.result.final_action as string) || "allow")) as never
                  }
                />
                <span className="font-medium text-slate-200">
                  {(resolution.result.plain as PlainDecision | undefined)?.action || resolution.decision}
                </span>
                <span className="text-xs text-slate-500">direct tool call · approval {resolution.decision}</span>
              </div>
              <div className="mt-1 text-slate-300">{(resolution.result.plain as PlainDecision | undefined)?.reason}</div>
              <div className="mt-1 text-xs text-cyan-200">
                Real effect: {(resolution.result.plain as PlainDecision | undefined)?.effect}
              </div>
            </div>
          )}

          {run.final_answer && (
            <div
              data-testid="agent-final-answer"
              className="mb-4 rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-3 text-sm text-slate-100"
            >
              <div className="mb-1 text-[11px] font-semibold uppercase tracking-wide text-emerald-300">
                Final answer from the model
              </div>
              <div className="whitespace-pre-wrap">{run.final_answer}</div>
            </div>
          )}
          {run.error && (
            <div
              data-testid="agent-error"
              className="mb-4 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-100"
            >
              {run.error}
            </div>
          )}
          {!run.final_answer && run.status === "pending_approval" && (
            <div className="mb-4 text-xs text-slate-400">
              No final answer yet — the agent is paused until you approve or deny the pending tool call above.
            </div>
          )}

          <StepTimeline steps={run.steps} testId="agent-timeline" />
        </Card>
      )}

      <Card
        title="Pending approvals inbox"
        subtitle="Every ask, including direct tool calls from /v1/proxy/execute or MCP, is stored in the database until a human decides."
        right={
          <Button variant="ghost" onClick={() => void refreshPending()}>
            Refresh
          </Button>
        }
      >
        <ErrorBox message={inboxError} />
        {pending.length === 0 ? (
          <div className="text-sm text-slate-500">No calls are waiting for approval.</div>
        ) : (
          <ul className="space-y-2" data-testid="pending-approvals">
            {pending.map((a) => (
              <li key={a.id} className="rounded-lg border border-slate-800 bg-slate-950/40 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="mono text-sm font-semibold text-slate-100">{a.tool}</span>
                  <span className="mono max-w-full truncate text-[11px] text-slate-500">
                    {JSON.stringify(a.arguments)}
                  </span>
                  {a.simulated && (
                    <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-amber-300">
                      Simulated
                    </span>
                  )}
                  <span className="ml-auto text-[11px] text-slate-500">
                    {a.simulated ? "Simulated backend" : "Live backend"} · session {a.session_id}
                  </span>
                </div>
                <div className="mt-1 text-xs text-slate-300">{a.plain_reason}</div>
                {a.explanation && (
                  <details className="mt-1 text-[11px] text-slate-500">
                    <summary className="cursor-pointer hover:text-slate-300">Show details</summary>
                    <div className="mono mt-1 break-words text-slate-400">{a.explanation}</div>
                  </details>
                )}
                <div className="mt-2 flex gap-2">
                  <Button
                    variant="ghost"
                    data-testid={`inbox-approve-${a.id}`}
                    disabled={deciding !== null}
                    onClick={() => void decide(a.id, true)}
                  >
                    Approve
                  </Button>
                  <Button
                    variant="danger"
                    data-testid={`inbox-deny-${a.id}`}
                    disabled={deciding !== null}
                    onClick={() => void decide(a.id, false)}
                  >
                    Deny
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}
