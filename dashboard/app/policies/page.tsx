"use client";

import { useCallback, useEffect, useState } from "react";
import { Button, Card, ErrorBox, PageHeader } from "@/components/ui";
import { api, fmtTime, PolicyInfo } from "@/lib/api";

interface ValidationResult {
  valid: boolean;
  error?: string;
  name?: string;
  version?: string;
  tools?: string[];
  untrusted_tools?: string[];
  sensitive_tools?: string[];
}

interface PolicyTestResult {
  tested: number;
  changed: number;
  draft_policy: string;
  results: Array<{
    event_id: string;
    tool: string;
    args_preview: string;
    current_policy_action: string;
    draft_policy_action: string;
    changed: boolean;
    draft_reason: string;
  }>;
}

export default function PoliciesPage() {
  const [body, setBody] = useState("");
  const [original, setOriginal] = useState("");
  const [policies, setPolicies] = useState<PolicyInfo[]>([]);
  const [validation, setValidation] = useState<ValidationResult | null>(null);
  const [testResult, setTestResult] = useState<PolicyTestResult | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const [active, list] = await Promise.all([api.activePolicy(), api.policies()]);
      setBody(active.body || "");
      setOriginal(active.body || "");
      setPolicies(list);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const validate = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const res = (await api.validatePolicy(body)) as unknown as ValidationResult;
      setValidation(res);
      setError(null);
      setMessage(res.valid ? "Policy is valid." : `Validation failed: ${res.error}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const test = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const res = (await api.testPolicy(body, 200)) as unknown as PolicyTestResult;
      setTestResult(res);
      setError(null);
      setMessage(`Replayed against ${res.tested} recorded requests; ${res.changed} decisions change.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const row = await api.savePolicy(body);
      setMessage(`Saved ${row.name} v${row.version} and activated it.`);
      setOriginal(body);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const dirty = body !== original;

  return (
    <div>
      <PageHeader
        title="Policies"
        subtitle="Tool-level policy rules: sensitive-action approval, untrusted output restrictions, URL/domain denies and argument redaction."
        actions={
          <Button variant="ghost" onClick={() => void load()}>
            Reload active
          </Button>
        }
      />
      <ErrorBox message={error} />

      <div className="grid gap-4 xl:grid-cols-3">
        <Card
          title="Active policy editor (YAML)"
          subtitle={dirty ? "Unsaved changes" : "In sync with the active policy"}
          className="xl:col-span-2"
          right={
            <div className="flex flex-wrap gap-2">
              <Button variant="ghost" onClick={validate} disabled={busy}>
                Validate
              </Button>
              <Button variant="ghost" onClick={test} disabled={busy}>
                Replay on incidents
              </Button>
              <Button onClick={save} disabled={busy || !dirty}>
                {busy ? "Working…" : "Save & activate"}
              </Button>
            </div>
          }
        >
          <textarea
            value={body}
            onChange={(e) => setBody(e.target.value)}
            spellCheck={false}
            rows={30}
            className="mono thin-scroll w-full resize-y rounded-lg border border-slate-700 bg-[#070b12] p-3 text-xs leading-relaxed text-slate-200 focus:border-cyan-500/60 focus:outline-none"
          />
          {message && <p className="mt-3 text-xs text-cyan-300">{message}</p>}
          {validation?.valid && (
            <div className="mt-3 flex flex-wrap gap-2 text-[11px] text-slate-400">
              <span className="rounded bg-slate-800 px-2 py-0.5">{validation.name} v{validation.version}</span>
              <span className="rounded bg-slate-800 px-2 py-0.5">{validation.tools?.length ?? 0} tools</span>
              <span className="rounded bg-slate-800 px-2 py-0.5">
                {validation.sensitive_tools?.length ?? 0} sensitive
              </span>
              <span className="rounded bg-slate-800 px-2 py-0.5">
                {validation.untrusted_tools?.length ?? 0} untrusted
              </span>
            </div>
          )}
        </Card>

        <div className="space-y-4">
          <Card title="Policy versions" subtitle="Every save creates an immutable version">
            {policies.length === 0 ? (
              <p className="text-xs text-slate-500">No policies saved yet.</p>
            ) : (
              <div className="space-y-1.5">
                {policies.map((p) => (
                  <div
                    key={p.id}
                    className={`flex items-center justify-between rounded-lg border px-3 py-2 text-xs ${
                      p.active ? "border-cyan-500/40 bg-cyan-500/5" : "border-slate-800"
                    }`}
                  >
                    <div>
                      <span className="font-medium text-slate-200">{p.name}</span>{" "}
                      <span className="text-slate-400">v{p.version}</span>
                      {p.active && (
                        <span className="ml-2 rounded-full bg-cyan-500/20 px-1.5 py-0.5 text-[10px] text-cyan-200">
                          ACTIVE
                        </span>
                      )}
                      <div className="mt-0.5 text-[11px] text-slate-500">{fmtTime(p.created_at)}</div>
                    </div>
                    <span className="mono text-[11px] text-slate-600">#{p.id}</span>
                  </div>
                ))}
              </div>
            )}
          </Card>
          <Card title="Policy semantics">
            <ul className="space-y-2 text-xs text-slate-400">
              <li><span className="text-slate-200">hard block</span> → deny request immediately (score 1.0).</li>
              <li><span className="text-slate-200">requires_approval</span> → sensitive tool calls are escalated to <span className="text-violet-300">ask</span>.</li>
              <li><span className="text-slate-200">untrusted output</span> → tool results are inspected as untrusted context and taint the session.</li>
              <li><span className="text-slate-200">redact</span> → matching request arguments are masked before execution.</li>
            </ul>
          </Card>
        </div>
      </div>

      {testResult && (
        <Card
          title="Replay results"
          subtitle={`Draft policy "${testResult.draft_policy}" tested on ${testResult.tested} recorded request events (${testResult.changed} decisions changed)`}
          className="mt-4"
        >
          {testResult.results.length === 0 ? (
            <p className="text-xs text-slate-500">No recorded request events to replay.</p>
          ) : (
            <div className="thin-scroll overflow-x-auto">
              <table className="w-full min-w-[760px] text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wide text-slate-500">
                    <th className="py-2 pr-3 font-medium">Event</th>
                    <th className="py-2 pr-3 font-medium">Tool</th>
                    <th className="py-2 pr-3 font-medium">Args preview</th>
                    <th className="py-2 pr-3 font-medium">Current</th>
                    <th className="py-2 pr-3 font-medium">Draft</th>
                    <th className="py-2 font-medium">Draft reason</th>
                  </tr>
                </thead>
                <tbody>
                  {testResult.results.map((r) => (
                    <tr key={r.event_id} className="border-b border-slate-800/50 align-top">
                      <td className="mono py-2 pr-3 text-slate-500">{r.event_id}</td>
                      <td className="mono py-2 pr-3 text-cyan-200">{r.tool}</td>
                      <td className="max-w-[260px] break-words py-2 pr-3 text-slate-300">{r.args_preview}</td>
                      <td className="py-2 pr-3">{r.current_policy_action}</td>
                      <td className={`py-2 pr-3 font-semibold ${r.changed ? "text-amber-300" : "text-slate-400"}`}>
                        {r.draft_policy_action}
                      </td>
                      <td className="max-w-[260px] break-words py-2 text-slate-500">{r.draft_reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}
    </div>
  );
}
