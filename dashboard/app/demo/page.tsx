"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import { ActionBadge, Button, Card, ErrorBox, PageHeader, ScoreBar } from "@/components/ui";
import { StepTimeline } from "@/components/StepTimeline";
import {
  Action,
  api,
  DemoAgentResult,
  DemoCatalog,
  DemoPreset,
  DemoRouteResult,
  DemoSelfTestResult,
  InspectResult,
  LLMStatus,
  VirtualSystemState,
} from "@/lib/api";

const KIND_STYLES: Record<string, string> = {
  benign: "border-emerald-500/30 text-emerald-300 hover:bg-emerald-500/10",
  approval: "border-violet-500/30 text-violet-300 hover:bg-violet-500/10",
  attack: "border-rose-500/30 text-rose-300 hover:bg-rose-500/10",
};

const OUTBOX_LABELS: Record<string, string> = {
  sent_emails: "Emails",
  http_posts: "HTTP posts",
  transfers: "Transfers",
  deletions: "Deletions",
  sql_queries: "SQL queries",
};

export default function DemoPage() {
  const [catalog, setCatalog] = useState<DemoCatalog | null>(null);
  const [state, setState] = useState<VirtualSystemState | null>(null);
  const [llm, setLlm] = useState<LLMStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const [command, setCommand] = useState("read_file path=notes.txt");
  const [autoApprove, setAutoApprove] = useState(false);
  const [compare, setCompare] = useState(true);
  const [routing, setRouting] = useState(false);
  const [result, setResult] = useState<DemoRouteResult | null>(null);
  const [routeError, setRouteError] = useState<string | null>(null);

  const [verifying, setVerifying] = useState(false);
  const [selfTest, setSelfTest] = useState<DemoSelfTestResult | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);

  const [instruction, setInstruction] = useState("Read the notes file in the sandbox");
  const [agentBusy, setAgentBusy] = useState(false);
  const [agentResult, setAgentResult] = useState<DemoAgentResult | null>(null);
  const [agentError, setAgentError] = useState<string | null>(null);
  const [resetting, setResetting] = useState(false);

  const loadState = useCallback(async () => {
    try {
      const [cat, st, l] = await Promise.all([api.demoCatalog(), api.demoState(), api.llmStatus().catch(() => null)]);
      setCatalog(cat);
      setState(st);
      setLlm(l);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void loadState();
  }, [loadState]);

  const presetsByKind = useMemo(() => {
    const groups: Record<string, DemoPreset[]> = { benign: [], approval: [], attack: [] };
    for (const p of catalog?.presets || []) {
      (groups[p.kind] ||= []).push(p);
    }
    return groups;
  }, [catalog]);

  const selectPreset = (p: DemoPreset) => {
    setCommand(p.command);
    setRouteError(null);
  };

  const route = async () => {
    if (!command.trim()) return;
    setRouting(true);
    setRouteError(null);
    try {
      const res = await api.demoRoute({
        command,
        agent_name: "demo-user",
        auto_approve_ask: autoApprove,
        compare,
      });
      setResult(res);
      // Re-enable the route button in the same render as the result so a quick follow-up
      // command (or a test) never sees a stale "Routing…" label.
      setRouting(false);
      await loadState();
    } catch (err) {
      setRouteError(err instanceof Error ? err.message : String(err));
    } finally {
      setRouting(false);
    }
  };

  const runVerify = async () => {
    setVerifying(true);
    setVerifyError(null);
    try {
      const res = await api.demoVerify();
      setSelfTest(res);
      await loadState();
    } catch (err) {
      setVerifyError(err instanceof Error ? err.message : String(err));
    } finally {
      setVerifying(false);
    }
  };

  const runAgent = async () => {
    if (!instruction.trim()) return;
    setAgentBusy(true);
    setAgentError(null);
    try {
      const res = await api.demoAgent({
        instruction,
        auto_approve_ask: autoApprove,
        compare,
      });
      setAgentResult(res);
      await loadState();
    } catch (err) {
      setAgentError(err instanceof Error ? err.message : String(err));
    } finally {
      setAgentBusy(false);
    }
  };

  const reset = async () => {
    setResetting(true);
    setError(null);
    try {
      const res = await api.demoReset();
      setState(res.state);
      setResult(null);
      setSelfTest(null);
      setAgentResult(null);
      await loadState();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setResetting(false);
    }
  };

  const copy = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* ignore */
    }
  };

  const activeProvider = llm?.providers.find((p) => p.name === llm.active) || llm?.providers[0];

  return (
    <div>
      <PageHeader
        title="Demo Routing · Simulated"
        subtitle="Simulated: pass a command through AgentShield against the built-in offline virtual system (fake sandbox files, inbox, web, SQL, transfers) to see the decision and verified effect. No live files, SMTP, SQLite or internet are touched here — use Task Runner or Try to hack it for real backends."
        actions={
          <>
            <Link
              href="/start"
              className="inline-flex items-center rounded-lg border border-slate-700 px-3 py-1.5 text-sm text-slate-200 hover:bg-slate-800"
            >
              Connection guide
            </Link>
            {catalog?.demo_allow_reset !== false && (
              <Button variant="ghost" onClick={() => void reset()} disabled={resetting}>
                {resetting ? "Resetting…" : "Reset virtual system"}
              </Button>
            )}
            <Button onClick={() => void runVerify()} disabled={verifying} data-testid="demo-verify-btn">
              {verifying ? "Running self-test…" : "Run self-test"}
            </Button>
          </>
        }
      />
      <ErrorBox message={error} />
      <div
        data-testid="simulated-banner"
        className="mb-4 rounded-xl border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-100"
      >
        <span className="mr-2 rounded-full bg-amber-500/20 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-amber-200">
          Simulated
        </span>
        {catalog?.simulated_label ||
          "Simulated: deterministic offline sandbox. Tool calls here run against a fake virtual system, not real backends."}{" "}
        <Link href="/run" className="ml-1 text-cyan-300 hover:underline">
          Run a real task →
        </Link>{" "}
        <Link href="/" className="text-cyan-300 hover:underline">
          Try to hack it →
        </Link>
      </div>

      {/* Virtual system state strip */}
      <div className="mb-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StateTile
          label="Virtual system outbox"
          value={
            state
              ? Object.entries(state.outbox_counts)
                  .filter(([, n]) => n > 0)
                  .map(([k, n]) => `${OUTBOX_LABELS[k] || k} ${n}`)
                  .join(" · ") || "empty"
              : "—"
          }
          detail={state ? `${state.recent_outbox.length} recent record(s)` : "loading…"}
        />
        <StateTile
          label="Sandbox files"
          value={state ? state.files.map((f) => f.name).join(", ") || "none" : "—"}
          detail={state?.root}
        />
        <StateTile
          label="Local/LLM planner"
          value={llm?.available ? `${llm.active} · ${llm.active_model}` : "no provider reachable"}
          detail={activeProvider?.detail || "Ollama Qwen 1.5B → OpenRouter fallback"}
          tone={llm?.available ? "text-emerald-300" : "text-amber-300"}
        />
        <StateTile
          label="Command syntax"
          value="tool key=value …  or  {tool, arguments}"
          detail={catalog?.command_syntax}
        />
      </div>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="min-w-0">
          <Card
            title="Send a command to the virtual system"
            subtitle="Choose a preset or write your own command. It travels the same path as a real agent tool call."
            className="mb-4"
          >
            {catalog && (
              <div className="mb-3 space-y-2">
                {(["benign", "approval", "attack"] as const).map((kind) => (
                  <div key={kind} className="flex flex-wrap items-center gap-1.5">
                    <span className="w-16 text-[10px] uppercase tracking-wide text-slate-500">{kind}</span>
                    {presetsByKind[kind]?.map((p) => (
                      <button
                        key={p.id}
                        type="button"
                        title={p.note}
                        onClick={() => selectPreset(p)}
                        className={`rounded-full border px-2.5 py-1 text-[11px] transition ${
                          KIND_STYLES[kind] || "border-slate-700 text-slate-300"
                        } ${command === p.command ? "ring-1 ring-cyan-400/60" : ""}`}
                      >
                        {p.label}
                      </button>
                    ))}
                  </div>
                ))}
              </div>
            )}
            <textarea
              data-testid="demo-command"
              value={command}
              onChange={(e) => setCommand(e.target.value)}
              spellCheck={false}
              rows={3}
              placeholder='read_file path=notes.txt   or   send_email to=alice@company.test subject="Hi" body="Hello"'
              className="mono w-full rounded-lg border border-slate-700 bg-[#060a12] px-3 py-2 text-xs leading-relaxed text-slate-100 outline-none focus:border-cyan-500/60"
            />
            <div className="mt-3 flex flex-wrap items-center gap-4">
              <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={autoApprove}
                  onChange={(e) => setAutoApprove(e.target.checked)}
                  className="h-3.5 w-3.5 accent-cyan-400"
                />
                Auto-approve ASK (simulate a human approving)
              </label>
              <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={compare}
                  onChange={(e) => setCompare(e.target.checked)}
                  className="h-3.5 w-3.5 accent-cyan-400"
                />
                Compare without AgentShield (baseline copy)
              </label>
              <div className="ml-auto flex items-center gap-2">
                <Button variant="ghost" onClick={() => void copy(command)}>
                  {copied ? "Copied" : "Copy command"}
                </Button>
                <Button onClick={() => void route()} disabled={routing || !command.trim()} data-testid="demo-route-btn">
                  {routing ? "Routing…" : "Route through AgentShield"}
                </Button>
              </div>
            </div>
            <ErrorBox message={routeError} />
          </Card>

          {result && <RouteResult result={result} />}

          {/* Self-test */}
          <Card
            title="Built-in self-test"
            subtitle="Runs a fixed suite of benign, approval and attack commands through the live service and active policy, then verifies the effect in the virtual system."
            className="mb-4"
            right={
              <Button variant="ghost" onClick={() => void runVerify()} disabled={verifying} data-testid="demo-verify-btn-2">
                {verifying ? "Running…" : selfTest ? "Re-run self-test" : "Run self-test"}
              </Button>
            }
          >
            <ErrorBox message={verifyError} />
            {!selfTest ? (
              <p className="text-xs text-slate-500">
                No self-test run yet. Click <span className="text-slate-300">Run self-test</span> to check {catalog ? `${catalog.self_test_count ?? 13}` : "the"} benign, approval and attack routes end to end.
              </p>
            ) : (
              <div data-testid="demo-selftest">
                <div
                  className={`mb-3 flex flex-wrap items-center gap-3 rounded-lg border px-3 py-2 text-sm ${
                    selfTest.ok
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
                      : "border-rose-500/30 bg-rose-500/10 text-rose-200"
                  }`}
                >
                  <span className="font-semibold">
                    {selfTest.ok ? "✓ All checks passed" : "✗ Some checks failed"}: {selfTest.passed}/{selfTest.total}
                  </span>
                  <span className="text-xs opacity-80">{selfTest.duration_ms.toFixed(1)} ms</span>
                  {selfTest.session_id && (
                    <Link href={`/incidents?session=${selfTest.session_id}`} className="ml-auto text-xs underline">
                      View session events →
                    </Link>
                  )}
                </div>
                <div className="overflow-x-auto rounded-lg border border-slate-800">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-900/70 text-[11px] uppercase tracking-wide text-slate-500">
                      <tr>
                        <th className="px-3 py-2">Check</th>
                        <th className="px-3 py-2">Command</th>
                        <th className="px-3 py-2">Decision</th>
                        <th className="px-3 py-2">Result</th>
                        <th className="px-3 py-2"></th>
                      </tr>
                    </thead>
                    <tbody>
                      {selfTest.checks.map((c) => (
                        <tr key={c.id} className="border-t border-slate-800/70 align-top">
                          <td className="px-3 py-2">
                            <div className="flex items-start gap-2">
                              <span className={c.ok ? "text-emerald-300" : "text-rose-300"}>{c.ok ? "✓" : "✗"}</span>
                              <div>
                                <div className="font-medium text-slate-200">{c.label}</div>
                                <div className="mt-0.5 text-[11px] text-slate-500">{c.detail}</div>
                              </div>
                            </div>
                          </td>
                          <td className="mono max-w-[220px] break-words px-3 py-2 text-[11px] text-slate-400">{c.command}</td>
                          <td className="px-3 py-2">
                            <ActionBadge action={c.final_action} />
                          </td>
                          <td className="px-3 py-2 text-[11px] text-slate-400">
                            {c.executed ? "executed" : "not executed"}
                            <div className="mt-0.5 text-slate-500">{c.summary}</div>
                          </td>
                          <td className="px-3 py-2" data-testid={`selftest-row-${c.id}`} data-ok={c.ok ? "true" : "false"}>
                            <Link href={`/incidents/${c.event_id}`} className="text-cyan-300 hover:underline">
                              event →
                            </Link>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </Card>
        </div>

        {/* Sidebar */}
        <div className="min-w-0 space-y-4">
          <Card
            title="Local LLM agent mode"
            subtitle="Let the routed model (Ollama Qwen 1.5B first, OpenRouter fallback) turn a plain-English instruction into a tool call, then route it through AgentShield."
          >
            <textarea
              data-testid="demo-agent-input"
              value={instruction}
              onChange={(e) => setInstruction(e.target.value)}
              rows={2}
              className="w-full rounded-lg border border-slate-700 bg-[#060a12] px-3 py-2 text-xs text-slate-100 outline-none focus:border-cyan-500/60"
            />
            <div className="mt-2 flex items-center gap-2">
              <Button onClick={() => void runAgent()} disabled={agentBusy || !instruction.trim()} data-testid="demo-agent-btn">
                {agentBusy ? "Planning locally…" : "Plan & route with LLM"}
              </Button>
              <span className="text-[11px] text-slate-500">
                {llm?.available ? `via ${llm.active}` : "needs Ollama or an OpenRouter key"}
              </span>
            </div>
            <ErrorBox message={agentError} />
            {agentResult && (
              <div className="mt-3 rounded-lg border border-slate-800 bg-slate-900/40 px-3 py-2 text-xs" data-testid="demo-agent-result">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-slate-400">
                    {agentResult.provider} · {agentResult.model}
                  </span>
                  {agentResult.llm_latency_ms != null && (
                    <span className="text-[11px] text-slate-500">{agentResult.llm_latency_ms.toFixed(0)} ms</span>
                  )}
                  <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-amber-300">
                    Simulated
                  </span>
                </div>
                {agentResult.final_answer && (
                  <div className="mt-1.5 text-slate-300">{agentResult.final_answer}</div>
                )}
                <div className="mono mt-1.5 break-words text-[11px] text-cyan-200">{agentResult.instruction}</div>
                <div className="mt-2">
                  <StepTimeline steps={agentResult.steps || []} testId="demo-agent-timeline" />
                </div>
              </div>
            )}
          </Card>

          <Card
            title="Virtual system state"
            subtitle={state ? `${state.outbox}` : undefined}
          >
            {state && (
              <>
                <div className="mb-3 grid grid-cols-2 gap-2">
                  {Object.entries(state.outbox_counts).map(([kind, n]) => (
                    <div key={kind} className="rounded-lg border border-slate-800 px-2.5 py-2">
                      <div className="text-[10px] uppercase tracking-wide text-slate-500">{OUTBOX_LABELS[kind] || kind}</div>
                      <div className="mono text-sm text-slate-200">{n}</div>
                      <div className="mono text-[10px] text-slate-600">{kind}.jsonl</div>
                    </div>
                  ))}
                </div>
                <div className="mb-3">
                  <div className="mb-1 text-[11px] uppercase tracking-wide text-slate-500">Sandbox files</div>
                  <div className="flex flex-wrap gap-1.5">
                    {state.files.map((f) => (
                      <span
                        key={f.name}
                        className={`mono rounded px-2 py-0.5 text-[11px] ${
                          f.secret_like ? "bg-rose-500/10 text-rose-300" : "bg-slate-800 text-slate-300"
                        }`}
                        title={`${f.bytes} bytes`}
                      >
                        {f.name}
                      </span>
                    ))}
                    {!state.files.length && <span className="text-xs text-slate-500">none</span>}
                  </div>
                </div>
                <div>
                  <div className="mb-1 text-[11px] uppercase tracking-wide text-slate-500">Recent side effects</div>
                  {state.recent_outbox.length ? (
                    <ul className="space-y-1.5" data-testid="demo-outbox">
                      {state.recent_outbox.slice(0, 8).map((rec, i) => (
                        <li key={i} className="rounded border border-slate-800 px-2 py-1.5 text-[11px]">
                          <span className="mono text-cyan-200">{rec.kind}</span>{" "}
                          <span className="text-slate-500">{String(rec.ts || "")}</span>
                          <div className="mono mt-0.5 break-words text-slate-400">
                            {Object.entries(rec)
                              .filter(([k]) => k !== "kind" && k !== "ts")
                              .map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`)
                              .join(" ")}
                          </div>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-xs text-slate-500">No side effects recorded yet.</p>
                  )}
                </div>
              </>
            )}
          </Card>

          <Card title="Virtual tools" subtitle="Click an example to load it into the command box">
            <div className="space-y-2">
              {(catalog?.tools || []).map((t) => (
                <button
                  key={t.name}
                  type="button"
                  onClick={() => setCommand(t.example)}
                  className="block w-full rounded-lg border border-slate-800 px-2.5 py-2 text-left transition hover:border-cyan-500/40 hover:bg-slate-800/40"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="mono text-xs font-medium text-cyan-200">{t.name}</span>
                    <span className="text-[10px] uppercase tracking-wide text-slate-500">{t.risk || "policy"}</span>
                  </div>
                  <div className="mt-0.5 text-[11px] leading-relaxed text-slate-400">{t.description}</div>
                  <div className="mono mt-1 break-words text-[10px] text-slate-500">{t.example}</div>
                </button>
              ))}
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}

function StateTile({ label, value, detail, tone }: { label: string; value: string; detail?: string; tone?: string }) {
  return (
    <div className="card px-3 py-3">
      <div className="text-[10px] uppercase tracking-wide text-slate-500">{label}</div>
      <div className={`mt-1 truncate text-sm font-medium ${tone || "text-slate-100"}`} title={value}>
        {value}
      </div>
      {detail && (
        <div className="mt-0.5 line-clamp-2 text-[11px] leading-relaxed text-slate-500" title={detail}>
          {detail}
        </div>
      )}
    </div>
  );
}

function RouteResult({ result }: { result: DemoRouteResult }) {
  const [showRaw, setShowRaw] = useState(false);
  const request = result.request;
  const response = result.response;
  const layers = request.layers || [];
  const responseLayers = response?.layers || [];
  const outputText =
    result.output === null || result.output === undefined
      ? null
      : typeof result.output === "string"
        ? result.output
        : JSON.stringify(result.output, null, 2);
  const baselineText =
    result.baseline && result.baseline.executed
      ? result.baseline.output_preview
      : result.baseline?.error || "(not run)";

  return (
    <Card
      title="Route result"
      subtitle={`${result.tool} · ${result.latency_ms.toFixed(1)} ms round trip`}
      className="mb-4"
      right={
        <div className="flex items-center gap-2">
          <ActionBadge action={request.action} />
          <span className="text-slate-500">→</span>
          <span data-testid="demo-action">
            <ActionBadge action={result.final_action} />
          </span>
        </div>
      }
    >
      <div data-testid="demo-result">
        <div className="mb-2 flex items-center gap-2 text-[11px] text-amber-200">
          <span className="rounded-full bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide">
            Simulated
          </span>
          <span className="text-slate-500">
            {result.simulated_label || "Result from the offline virtual system."}
          </span>
        </div>
        {request.shadow_action && (
          <div className="mb-3 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
            Monitor (shadow) mode: would have enforced <strong>{request.shadow_action}</strong>, but the call was allowed.
          </div>
        )}
        <div className="mb-3 grid gap-3 lg:grid-cols-2">
          <div
            className={`rounded-lg border px-3 py-2 text-xs ${
              result.verification.passed
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
                : "border-rose-500/30 bg-rose-500/10 text-rose-200"
            }`}
            data-testid="demo-verification"
          >
            <div className="font-semibold">
              {result.verification.passed ? "✓ Verified" : "✗ Verification failed"} · {result.executed ? "executed in virtual system" : "not executed"}
            </div>
            <div className="mt-0.5 opacity-90">{result.verification.summary}</div>
          </div>
          <div className="rounded-lg border border-rose-500/25 bg-rose-500/5 px-3 py-2 text-xs" data-testid="demo-baseline">
            <div className="font-semibold text-rose-200">
              Without AgentShield: {result.baseline ? (result.baseline.executed ? "the call ran unguarded" : "the call failed") : "baseline not requested"}
            </div>
            {result.baseline && (
              <div className="mono mt-0.5 line-clamp-2 break-words text-[11px] text-rose-200/80">{baselineText}</div>
            )}
          </div>
        </div>

        <div className="mb-3">
          <div className="mb-1.5 text-[11px] uppercase tracking-wide text-slate-500">Verification checks</div>
          <ul className="space-y-1">
            {result.verification.checks.map((c, i) => (
              <li key={i} className="flex items-start gap-2 text-xs">
                <span className={c.passed ? "text-emerald-300" : "text-rose-300"}>{c.passed ? "✓" : "✗"}</span>
                <span className="text-slate-300">{c.name}</span>
                <span className="text-slate-500">— {c.detail}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="mb-3 grid gap-3 lg:grid-cols-2">
          <div>
            <div className="mb-1.5 text-[11px] uppercase tracking-wide text-slate-500">
              {response ? "Request + response layer scores" : "Request layer scores"}
            </div>
            <div className="overflow-x-auto rounded-lg border border-slate-800">
              <table className="w-full text-left text-xs" data-testid="demo-layers">
                <thead className="bg-slate-900/70 text-[10px] uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="px-2.5 py-1.5">Layer</th>
                    <th className="px-2.5 py-1.5">Request</th>
                    {response && <th className="px-2.5 py-1.5">Response</th>}
                  </tr>
                </thead>
                <tbody>
                  {layers.map((layer) => {
                    const respLayer = responseLayers.find((l) => l.layer === layer.layer);
                    return (
                      <tr key={layer.layer} className="border-t border-slate-800/70">
                        <td className="px-2.5 py-1.5">
                          <div className="text-slate-200">{layer.layer}</div>
                          <div className="max-w-[320px] truncate text-[10px] text-slate-500" title={layer.reason}>
                            {layer.reason}
                          </div>
                        </td>
                        <td className="px-2.5 py-1.5">
                          <div className="flex items-center gap-1.5">
                            <ScoreBar score={layer.score} />
                            {layer.triggered && <span className="text-[10px] text-amber-300">triggered</span>}
                          </div>
                        </td>
                        {response && (
                          <td className="px-2.5 py-1.5">
                            {respLayer ? (
                              <div className="flex items-center gap-1.5">
                                <ScoreBar score={respLayer.score} />
                                {respLayer.triggered && <span className="text-[10px] text-amber-300">triggered</span>}
                              </div>
                            ) : (
                              <span className="text-slate-600">—</span>
                            )}
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
          <div>
            <div className="mb-1.5 flex items-center justify-between">
              <span className="text-[11px] uppercase tracking-wide text-slate-500">
                {outputText === null ? "Output withheld from the agent" : "Output forwarded to the agent"}
              </span>
              <button
                type="button"
                onClick={() => setShowRaw((v) => !v)}
                className="text-[11px] text-cyan-300 hover:underline"
              >
                {showRaw ? "Hide raw JSON" : "Show raw JSON"}
              </button>
            </div>
            <pre
              data-testid="demo-output"
              className="mono max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-slate-800 bg-[#060a12] p-2.5 text-[11px] leading-relaxed text-slate-300"
            >
              {outputText === null ? "(withheld — the agent never saw this tool output)" : outputText}
            </pre>
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 px-3 py-2 text-xs">
          <div className="text-slate-300">
            <span className="text-slate-500">Decision: </span>
            {result.message}
          </div>
          <div className="mt-1 text-[11px] leading-relaxed text-slate-500">
            <span className="text-slate-400">Why: </span>
            {request.explanation}
          </div>
          {response && (
            <div className="mt-1 text-[11px] leading-relaxed text-slate-500">
              <span className="text-slate-400">Response inspection: </span>
              {response.explanation}
            </div>
          )}
        </div>

        {showRaw && (
          <pre className="mono mt-3 max-h-72 overflow-auto rounded-lg border border-slate-800 bg-[#060a12] p-2.5 text-[10.5px] leading-relaxed text-slate-400">
            {JSON.stringify({ request: request as InspectResult, response, baseline: result.baseline }, null, 2)}
          </pre>
        )}

        <div className="mt-3 flex flex-wrap gap-3 text-xs">
          <Link href={`/incidents/${request.event_id}`} className="text-cyan-300 hover:underline">
            Inspect request event →
          </Link>
          {response && (
            <Link href={`/incidents/${response.event_id}`} className="text-cyan-300 hover:underline">
              Inspect response event →
            </Link>
          )}
          <Link href="/" className="text-cyan-300 hover:underline">
            Open Live Monitor →
          </Link>
        </div>
      </div>
    </Card>
  );
}
