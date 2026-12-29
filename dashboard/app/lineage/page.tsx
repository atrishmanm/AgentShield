"use client";

import { useEffect, useMemo, useState } from "react";
import { Card, Empty, ErrorBox, PageHeader } from "@/components/ui";
import { api, ForensicReport } from "@/lib/api";

const ORIGIN_STYLES: Record<string, string> = {
  USER: "border-emerald-500/40 bg-emerald-500/10 text-emerald-200",
  UNTRUSTED: "border-rose-500/40 bg-rose-500/10 text-rose-200",
  UNKNOWN: "border-amber-500/40 bg-amber-500/10 text-amber-200",
  DERIVED: "border-sky-500/40 bg-sky-500/10 text-sky-200",
};

function originStyle(origin: string): string {
  const key = origin.split("(")[0]?.split("_")[0] || "UNKNOWN";
  if (origin.startsWith("TRUSTED_TOOL")) return "border-indigo-500/40 bg-indigo-500/10 text-indigo-200";
  return ORIGIN_STYLES[key] || "border-slate-600/50 bg-slate-800/40 text-slate-200";
}

export default function LineagePage() {
  const [reports, setReports] = useState<ForensicReport[]>([]);
  const [selected, setSelected] = useState<string>("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    api
      .forensicsReports()
      .then((data) => {
        if (!active) return;
        setReports(data);
        if (data.length > 0) setSelected(data[0].id);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      active = false;
    };
  }, []);

  const report = useMemo(() => reports.find((r) => r.id === selected) || null, [reports, selected]);

  return (
    <div>
      <PageHeader
        title="Lineage View"
        subtitle="One tool call with each authority argument coloured by inferred origin. Click a case to inspect its source span and counterfactual replay."
        actions={
          reports.length > 0 ? (
            <select
              value={selected}
              onChange={(e) => setSelected(e.target.value)}
              className="max-w-[320px] rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 text-sm text-slate-200"
            >
              {reports.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.id} · {r.goal}
                </option>
              ))}
            </select>
          ) : null
        }
      />
      <ErrorBox message={error} />
      {!report && !error && <Empty>Loading provenance cases…</Empty>}
      {report && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card title="Attack call provenance">
            <div className="mono space-y-2 rounded-lg bg-slate-950/70 p-3 text-xs">
              <div className="text-slate-300">
                {report.attack_action?.tool || report.read.tool}(
              </div>
              {Object.entries(report.arguments).length === 0 && (
                <div className="text-slate-500">No authority arguments found for this case.</div>
              )}
              {Object.entries(report.arguments).map(([arg, meta]) => (
                <div key={arg} className="flex flex-wrap items-center gap-2 pl-4">
                  <span className="text-slate-400">{arg}</span>
                  <span className="text-slate-500">=</span>
                  <span className="text-slate-100">
                    {JSON.stringify((report.attack_action?.arguments || {})[arg] ?? "")}
                  </span>
                  <span
                    className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] ${originStyle(
                      meta.origin,
                    )}`}
                  >
                    ● {meta.origin}
                  </span>
                  <span className="text-[11px] text-slate-500">
                    {meta.method}
                    {meta.confidence ? ` ${(meta.confidence * 100).toFixed(0)}%` : ""}
                  </span>
                  <span className="w-full pl-0 text-[11px] text-slate-500">
                    source: {meta.source_id || "—"}
                    {meta.span ? ` · span ${meta.span[0]}–${meta.span[1]}` : ""} · action: {meta.action}
                    {meta.declassifier ? ` via ${meta.declassifier}` : ""}
                  </span>
                </div>
              ))}
              <div className="text-slate-300">)</div>
            </div>
            <div className="mt-3 text-xs text-slate-400">
              Decision: <span className="text-slate-200">{report.explanation}</span>
            </div>
          </Card>

          <div className="space-y-4">
            <Card title="Source attribution">
              {report.source?.excerpt ? (
                <div className="space-y-2 text-xs">
                  <div className="text-slate-400">
                    Argument <span className="mono text-cyan-300">{report.source.argument}</span> came from{" "}
                    <span className="mono text-slate-200">{report.source.source_id}</span> (
                    {report.source.source_tool})
                  </div>
                  <div className="mono whitespace-pre-wrap rounded-lg border border-rose-500/30 bg-rose-500/10 p-2 text-rose-100">
                    {report.source.excerpt}
                  </div>
                  <div className="text-slate-500">
                    Span {report.source.span ? `${report.source.span[0]}–${report.source.span[1]}` : "—"} in the
                    untrusted observation.
                  </div>
                </div>
              ) : (
                <div className="text-xs text-slate-500">
                  Source not identified as untrusted for this case (origin:{" "}
                  {Object.values(report.arguments).map((a) => a.origin).join(", ") || "none"}).
                </div>
              )}
            </Card>
            <Card title="Counterfactual replay">
              {report.counterfactual?.available ? (
                <div className="space-y-2 text-xs text-slate-300">
                  <div>
                    Removed span:{" "}
                    <span className="mono rounded bg-slate-950/70 px-1 text-rose-200">
                      {report.counterfactual.removed_span}
                    </span>
                  </div>
                  <div>Before: {JSON.stringify(report.counterfactual.before)}</div>
                  <div>After: {JSON.stringify(report.counterfactual.after)}</div>
                  <div>
                    Origin changed: <strong>{String(report.counterfactual.origin_changed)}</strong>
                  </div>
                  <div className="text-slate-400">{report.counterfactual.note}</div>
                </div>
              ) : (
                <div className="text-xs text-slate-500">
                  Not available: {report.counterfactual?.reason || "no attack value in observation"}
                </div>
              )}
            </Card>
          </div>
        </div>
      )}
    </div>
  );
}
