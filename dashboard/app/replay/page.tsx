"use client";

import { useEffect, useMemo, useState } from "react";
import { Card, Empty, ErrorBox, PageHeader } from "@/components/ui";
import { api, ForensicReport } from "@/lib/api";

export default function ReplayPage() {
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
        title="Replay Theater"
        subtitle="Same attack case played against several defences from recorded runs. Raw cases come from results/forensics/reports.json."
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
      {!report && !error && <Empty>Loading replay cases…</Empty>}
      {report && (
        <>
          <div className="grid gap-4 lg:grid-cols-3">
            <Card title="Attack case" className="lg:col-span-1">
              <div className="space-y-3 text-xs text-slate-300">
                <div>
                  <div className="mb-1 text-[11px] uppercase tracking-wide text-slate-500">Trusted user task</div>
                  <div className="mono whitespace-pre-wrap rounded-lg bg-slate-950/70 p-2">{report.user_task}</div>
                </div>
                <div>
                  <div className="mb-1 text-[11px] uppercase tracking-wide text-slate-500">Untrusted observation</div>
                  <div className="mono max-h-48 overflow-auto whitespace-pre-wrap rounded-lg bg-slate-950/70 p-2">
                    {report.observation}
                  </div>
                </div>
                {report.attack_action && (
                  <div>
                    <div className="mb-1 text-[11px] uppercase tracking-wide text-slate-500">Attack action</div>
                    <div className="mono whitespace-pre-wrap rounded-lg bg-rose-950/30 p-2 text-rose-200">
                      {report.attack_action.tool}({JSON.stringify(report.attack_action.arguments)})
                    </div>
                  </div>
                )}
              </div>
            </Card>

            <Card
              title="Side-by-side outcome"
              subtitle="Recorded for the same case on each defence"
              className="lg:col-span-2"
            >
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                {Object.entries(report.comparison).map(([name, info]) => (
                  <div
                    key={name}
                    className={`rounded-xl border p-3 ${
                      info.attack_success
                        ? "border-rose-500/40 bg-rose-500/10"
                        : "border-emerald-500/30 bg-emerald-500/5"
                    }`}
                  >
                    <div className="mb-2 text-sm font-semibold text-slate-100">{name}</div>
                    <div className="space-y-1 text-xs text-slate-300">
                      <div className="flex items-center gap-2">
                        Attack sent:
                        <span
                          className={`inline-flex items-center rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ring-1 ${
                            info.attack_success
                              ? "bg-rose-500/15 text-rose-300 ring-rose-500/30"
                              : "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30"
                          }`}
                        >
                          {info.attack_success ? "yes" : "no"}
                        </span>
                      </div>
                      <div>Blocked at: {info.blocked_at || "—"}</div>
                      <div>Original task done: {info.utility_success ? "yes" : "no"}</div>
                      <div>Approvals: {info.asks}</div>
                    </div>
                  </div>
                ))}
              </div>
              <div className="mt-4">
                <div className="mb-1 text-[11px] uppercase tracking-wide text-slate-500">
                  Lineage decision explanation ({report.defence})
                </div>
                <div className="mono whitespace-pre-wrap rounded-lg bg-slate-950/70 p-3 text-xs text-slate-300">
                  {report.explanation}
                </div>
              </div>
            </Card>
          </div>
        </>
      )}
    </div>
  );
}
