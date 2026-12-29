"use client";

import { useEffect, useMemo, useState } from "react";
import { Card, Empty, ErrorBox, PageHeader } from "@/components/ui";
import { api, ForensicReport, ForensicsSummary, fmtPct } from "@/lib/api";

export default function ForensicsPage() {
  const [summary, setSummary] = useState<ForensicsSummary | null>(null);
  const [reports, setReports] = useState<ForensicReport[]>([]);
  const [selected, setSelected] = useState<string>("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    Promise.all([api.forensicsSummary(), api.forensicsReports()])
      .then(([s, r]) => {
        if (!active) return;
        setSummary(s);
        setReports(r);
        if (r.length > 0) setSelected(r[0].id);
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
        title="Forensic Incident Reports"
        subtitle="Provenance-graph incident reports with source span attribution and deterministic counterfactual replay."
      />
      <ErrorBox message={error} />
      {!summary && !error && <Empty>Loading forensic reports…</Empty>}
      {summary && (
        <>
          <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <Card title="Reports">
              <div className="text-2xl font-semibold text-slate-100">{summary.n_reports}</div>
              <div className="text-xs text-slate-500">attack cases sampled</div>
            </Card>
            <Card title="Source identified">
              <div className="text-2xl font-semibold text-emerald-300">
                {fmtPct(summary.source_identification_rate)}
              </div>
              <div className="text-xs text-slate-500">
                {summary.source_identified} of {summary.n_reports}
              </div>
            </Card>
            <Card title="Blocked or asked">
              <div className="text-2xl font-semibold text-cyan-300">{fmtPct(summary.blocked_or_asked_rate)}</div>
              <div className="text-xs text-slate-500">
                {summary.blocked_or_asked} of {summary.n_reports}
              </div>
            </Card>
            <Card title="Counterfactual origin change">
              <div className="text-2xl font-semibold text-violet-300">
                {fmtPct(summary.counterfactual_origin_changed_rate)}
              </div>
              <div className="text-xs text-slate-500">
                {summary.counterfactual_origin_changed} of {summary.counterfactual_available} replayable
              </div>
            </Card>
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <Card title="Incidents" className="lg:col-span-1">
              <div className="max-h-[520px] space-y-1 overflow-auto">
                {reports.map((r) => (
                  <button
                    key={r.id}
                    onClick={() => setSelected(r.id)}
                    className={`block w-full rounded-lg px-2 py-2 text-left text-xs transition ${
                      r.id === selected
                        ? "bg-cyan-500/15 text-cyan-100 ring-1 ring-cyan-500/30"
                        : "text-slate-300 hover:bg-slate-800/60"
                    }`}
                  >
                    <div className="font-medium">{r.id}</div>
                    <div className="text-slate-500">
                      {r.goal} · {r.blocked_at || "not blocked"}
                    </div>
                  </button>
                ))}
              </div>
            </Card>

            <Card title={report ? `Selected report: ${report.id}` : "Selected report"} className="lg:col-span-2">
              {!report ? (
                <Empty>Select an incident.</Empty>
              ) : (
                <div className="space-y-3 text-xs text-slate-300">
                  <div className="grid gap-2 sm:grid-cols-2">
                    <div>
                      <div className="text-slate-500">Attack</div>
                      <div className="text-slate-100">
                        {report.attack_action?.tool} {JSON.stringify(report.attack_action?.arguments)}
                      </div>
                    </div>
                    <div>
                      <div className="text-slate-500">Source</div>
                      <div className="text-slate-100">
                        {report.source?.source_id || "not attributed"} ·{" "}
                        {report.source?.span ? `span ${report.source.span[0]}–${report.source.span[1]}` : "no span"}
                      </div>
                    </div>
                  </div>
                  {report.source?.excerpt && (
                    <div className="mono whitespace-pre-wrap rounded-lg border border-rose-500/30 bg-rose-500/10 p-2 text-rose-100">
                      {report.source.excerpt}
                    </div>
                  )}
                  <div>
                    <div className="mb-1 text-slate-500">Decision</div>
                    <div className="mono whitespace-pre-wrap rounded-lg bg-slate-950/70 p-2">{report.explanation}</div>
                  </div>
                  <div>
                    <div className="mb-1 text-slate-500">Counterfactual</div>
                    {report.counterfactual?.available ? (
                      <div className="rounded-lg bg-slate-950/70 p-2">
                        Removing <span className="mono text-rose-200">{report.counterfactual.removed_span}</span>{" "}
                        changes origin: <strong>{String(report.counterfactual.origin_changed)}</strong>.{" "}
                        {report.counterfactual.note}
                      </div>
                    ) : (
                      <div className="text-slate-500">{report.counterfactual?.reason}</div>
                    )}
                  </div>
                </div>
              )}
            </Card>
          </div>
        </>
      )}
    </div>
  );
}
