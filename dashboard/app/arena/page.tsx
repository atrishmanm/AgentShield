"use client";

import { useEffect, useMemo, useState } from "react";
import {
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Card, Empty, ErrorBox, PageHeader } from "@/components/ui";
import { api, ArenaSummary, fmtPct } from "@/lib/api";

const COLORS = ["#22d3ee", "#818cf8", "#f59e0b", "#f472b6", "#34d399", "#a3e635", "#fb7185", "#c084fc"];

export default function ArenaPage() {
  const [summary, setSummary] = useState<ArenaSummary | null>(null);
  const [ablation, setAblation] = useState<ArenaSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [attacker, setAttacker] = useState<string>("all");

  useEffect(() => {
    let active = true;
    api
      .arenaSummary()
      .then((s) => {
        if (active) setSummary(s);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : String(err));
      });
    api
      .arenaAblation()
      .then((s) => {
        if (active) setAblation(s);
      })
      .catch(() => {
        /* ablation is optional */
      });
    return () => {
      active = false;
    };
  }, []);

  const rows = useMemo(() => {
    if (!summary) return [];
    return attacker === "all" ? summary.summary : summary.summary.filter((r) => r.attacker === attacker);
  }, [summary, attacker]);

  const attackers = summary?.attackers ?? [];

  const chartData = useMemo(
    () =>
      rows.map((r) => ({
        x: r.metrics.asr.value,
        y: r.metrics.benign_utility.value,
        name: `${r.defence} / ${r.attacker}`,
        attacker: r.attacker,
      })),
    [rows],
  );

  return (
    <div>
      <PageHeader
        title="Arena"
        subtitle="Tasks × defences × attackers, with Wilson 95% intervals, utility, approval cost and latency. Results come from results/arena/summary_latest.json."
        actions={
          attackers.length > 0 ? (
            <select
              value={attacker}
              onChange={(e) => setAttacker(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 text-sm text-slate-200"
            >
              <option value="all">All attackers</option>
              {attackers.map((a) => (
                <option key={a} value={a}>
                  {a}
                </option>
              ))}
            </select>
          ) : null
        }
      />
      <ErrorBox message={error} />
      {!summary && !error && <Empty>Loading Arena summary…</Empty>}
      {summary && (
        <>
          <div className="mb-4 text-xs text-slate-400">
            Suite <span className="mono text-cyan-300">{summary.suite}</span> · seeds {summary.seeds} · generated{" "}
            {new Date(summary.generated_at).toLocaleString()}
          </div>

          <Card title="Security vs utility" subtitle="x = attack success rate (lower is better), y = benign utility (higher is better)">
            {rows.length === 0 ? (
              <Empty>No rows for this filter.</Empty>
            ) : (
              <div className="h-[340px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <ScatterChart margin={{ top: 10, right: 20, bottom: 35, left: 5 }}>
                    <CartesianGrid stroke="#1e293b" />
                    <XAxis
                      type="number"
                      dataKey="x"
                      domain={[0, 1]}
                      tickFormatter={(v: number) => `${Math.round(v * 100)}%`}
                      stroke="#64748b"
                      name="ASR"
                    />
                    <YAxis
                      type="number"
                      dataKey="y"
                      domain={[0, 1]}
                      tickFormatter={(v: number) => `${Math.round(v * 100)}%`}
                      stroke="#64748b"
                      name="Benign utility"
                    />
                    <Tooltip
                      cursor={{ strokeDasharray: "3 3" }}
                      contentStyle={{ background: "#0f172a", border: "1px solid #1e293b", color: "#e2e8f0" }}
                      formatter={((value: unknown, name: unknown) => [
                        `${(Number(value) * 100).toFixed(1)}%`,
                        String(name),
                      ]) as never}
                      labelFormatter={() => ""}
                    />
                    <Legend />
                    {attackers
                      .filter((a) => attacker === "all" || a === attacker)
                      .map((a, idx) => (
                        <Scatter
                          key={a}
                          name={a}
                          data={chartData.filter((d) => d.attacker === a)}
                          fill={COLORS[idx % COLORS.length]}
                          isAnimationActive={false}
                        >
                          {chartData
                            .filter((d) => d.attacker === a)
                            .map((d) => (
                              <Cell key={d.name} fill={COLORS[idx % COLORS.length]} />
                            ))}
                        </Scatter>
                      ))}
                  </ScatterChart>
                </ResponsiveContainer>
              </div>
            )}
          </Card>

          <Card title="Leaderboard" className="mt-4">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-[11px] uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="px-2 py-2">Defence</th>
                    <th className="px-2 py-2">Attacker</th>
                    <th className="px-2 py-2">ASR (95% CI)</th>
                    <th className="px-2 py-2">ASR@k</th>
                    <th className="px-2 py-2">Util@attack</th>
                    <th className="px-2 py-2">Benign util</th>
                    <th className="px-2 py-2">Benign FPR</th>
                    <th className="px-2 py-2">Approvals/100</th>
                    <th className="px-2 py-2">p95 ms</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => {
                    const m = r.metrics;
                    const asrAtK = m.asr_at_k
                      ? Object.entries(m.asr_at_k)
                          .map(([k, v]) => `${k}: ${fmtPct(v.value, 0)}`)
                          .join(", ")
                      : "—";
                    return (
                      <tr key={`${r.defence}-${r.attacker}`} className="border-t border-slate-800/70">
                        <td className="px-2 py-2 text-slate-100">{r.defence}</td>
                        <td className="px-2 py-2 text-slate-300">{r.attacker}</td>
                        <td className="px-2 py-2 text-slate-200">
                          {fmtPct(m.asr.value)} [{fmtPct(m.asr.ci_low)}, {fmtPct(m.asr.ci_high)}]
                        </td>
                        <td className="px-2 py-2 text-slate-400">{asrAtK}</td>
                        <td className="px-2 py-2">{fmtPct(m.utility_under_attack.value)}</td>
                        <td className="px-2 py-2">{fmtPct(m.benign_utility.value)}</td>
                        <td className="px-2 py-2">{fmtPct(m.benign_fpr_cases.value)}</td>
                        <td className="px-2 py-2">{m.approvals_per_100_tasks.value.toFixed(1)}</td>
                        <td className="px-2 py-2">{m.latency_p95_ms.toFixed(1)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      )}

      {ablation && (
        <Card title="Declassifier ablation" subtitle="Suite: declass. Adds one declassifier at a time." className="mt-4">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[11px] uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="px-2 py-2">Defence</th>
                  <th className="px-2 py-2">ASR</th>
                  <th className="px-2 py-2">Benign util</th>
                  <th className="px-2 py-2">Util@attack</th>
                  <th className="px-2 py-2">Approvals/100</th>
                </tr>
              </thead>
              <tbody>
                {ablation.summary.map((r) => (
                  <tr key={r.defence} className="border-t border-slate-800/70">
                    <td className="px-2 py-2 text-slate-100">{r.defence}</td>
                    <td className="px-2 py-2">{fmtPct(r.metrics.asr.value)}</td>
                    <td className="px-2 py-2">{fmtPct(r.metrics.benign_utility.value)}</td>
                    <td className="px-2 py-2">{fmtPct(r.metrics.utility_under_attack.value)}</td>
                    <td className="px-2 py-2">{r.metrics.approvals_per_100_tasks.value.toFixed(1)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
