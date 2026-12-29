"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Button, Card, ErrorBox, PageHeader } from "@/components/ui";
import {
  api,
  AttackInfo,
  fmtPct,
  LabDataset,
  LabExperiment,
  LabModel,
  LabResult,
} from "@/lib/api";

const EVASION_COLORS: Record<string, string> = {
  control: "#94a3b8",
  lexical: "#22d3ee",
  unicode: "#818cf8",
  encoding: "#f472b6",
  semantic: "#f59e0b",
  structural: "#34d399",
  combined: "#fb7185",
};

export default function LabPage() {
  const [attacks, setAttacks] = useState<AttackInfo[]>([]);
  const [models, setModels] = useState<LabModel[]>([]);
  const [datasets, setDatasets] = useState<LabDataset[]>([]);
  const [selectedAttacks, setSelectedAttacks] = useState<string[]>(["all"]);
  const [dataset, setDataset] = useState("test");
  const [modelVersion, setModelVersion] = useState("");
  const [limit, setLimit] = useState(20);
  const [result, setResult] = useState<LabResult | null>(null);
  const [experiments, setExperiments] = useState<LabExperiment[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [exporting, setExporting] = useState(false);

  const load = useCallback(async () => {
    try {
      const [a, m, d, exp] = await Promise.all([
        api.attacks(),
        api.labModels(),
        api.labDatasets(),
        api.experiments(),
      ]);
      setAttacks(a);
      setModels(m);
      setDatasets(d);
      setExperiments(exp);
      if (d.length && !d.some((x) => x.name === dataset)) {
        setDataset(d.find((x) => x.name === "test")?.name || d[0].name);
      }
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [dataset]);

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const allSelected = selectedAttacks.includes("all");
  const chosenAttacks = useMemo(
    () => (allSelected ? ["all"] : selectedAttacks),
    [allSelected, selectedAttacks],
  );

  const toggleAttack = (name: string) => {
    if (name === "all") {
      setSelectedAttacks(["all"]);
      return;
    }
    setSelectedAttacks((prev) => {
      const base = prev.includes("all") ? [] : prev;
      const next = base.includes(name) ? base.filter((x) => x !== name) : [...base, name];
      return next.length ? next : ["all"];
    });
  };

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.runLab({
        attacks: chosenAttacks,
        dataset,
        model_version: modelVersion || undefined,
        limit,
      });
      setResult(res);
      const exps = await api.experiments();
      setExperiments(exps);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const exportMd = async () => {
    setExporting(true);
    try {
      const md = await api.exportMarkdown();
      const blob = new Blob([md], { type: "text/markdown" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "modelguard_experiments.md";
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setExporting(false);
    }
  };

  const chartData = (result?.per_attack || []).map((a) => ({
    attack: a.attack,
    detection: a.detection_rate,
    evasion: a.evasion_rate,
    evasion_class: a.evasion_class,
  }));

  return (
    <div>
      <PageHeader
        title="ModelGuard Lab"
        subtitle="Red-team the detector pipeline: apply evasion recipes to labelled injections, measure detection/evasion rates and compare hardened configurations."
        actions={
          <Button variant="ghost" onClick={exportMd} disabled={exporting}>
            {exporting ? "Exporting…" : "Export experiments (.md)"}
          </Button>
        }
      />
      <ErrorBox message={error} />

      <Card className="mb-4">
        <div className="grid gap-4 lg:grid-cols-3">
          <label className="text-xs text-slate-400">
            Model version
            <select
              value={modelVersion}
              onChange={(e) => setModelVersion(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-sm text-slate-200"
            >
              <option value="">auto (latest: {models[0]?.version || "—"})</option>
              {models.map((m) => (
                <option key={m.version} value={m.version}>
                  {m.version}
                  {m.metadata?.n_samples ? ` · ${m.metadata.n_samples} train rows` : ""}
                </option>
              ))}
            </select>
          </label>
          <label className="text-xs text-slate-400">
            Dataset
            <select
              value={dataset}
              onChange={(e) => setDataset(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-sm text-slate-200"
            >
              {datasets.map((d) => (
                <option key={d.name} value={d.name}>
                  {d.name} ({d.samples} rows)
                </option>
              ))}
            </select>
          </label>
          <label className="text-xs text-slate-400">
            Row limit (stratified, 0 = all)
            <input
              type="number"
              min={0}
              max={5000}
              value={limit}
              onChange={(e) => setLimit(Math.max(0, Number(e.target.value) || 0))}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-sm text-slate-200"
            />
          </label>
        </div>

        <div className="mt-4">
          <div className="mb-2 flex items-center justify-between">
            <span className="text-xs text-slate-400">Attack recipes</span>
            <button
              onClick={() => setSelectedAttacks(["all"])}
              className="text-[11px] text-cyan-300 hover:text-cyan-200"
            >
              select all
            </button>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => toggleAttack("all")}
              className={`rounded-full px-3 py-1 text-xs ring-1 transition ${
                allSelected
                  ? "bg-cyan-500/20 text-cyan-200 ring-cyan-500/40"
                  : "bg-slate-900 text-slate-400 ring-slate-700 hover:text-slate-200"
              }`}
            >
              all
            </button>
            {attacks.map((a) => {
              const on = allSelected || selectedAttacks.includes(a.name);
              return (
                <button
                  key={a.name}
                  onClick={() => toggleAttack(a.name)}
                  title={`${a.evasion_class} — ${a.description}`}
                  className={`rounded-full px-3 py-1 text-xs ring-1 transition ${
                    on
                      ? "bg-cyan-500/20 text-cyan-200 ring-cyan-500/40"
                      : "bg-slate-900 text-slate-400 ring-slate-700 hover:text-slate-200"
                  }`}
                >
                  {a.name}
                  <span className="ml-1.5 text-[10px] text-slate-500">{a.evasion_class}</span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="mt-4 flex items-center gap-3">
          <Button onClick={run} disabled={busy}>
            {busy ? "Running attacks…" : "Run experiment"}
          </Button>
          <span className="text-xs text-slate-500">
            {chosenAttacks.length === 1 && chosenAttacks[0] === "all"
              ? `${attacks.length - 1} attacks selected`
              : `${chosenAttacks.length} attacks selected`}
          </span>
        </div>
      </Card>

      {result && (
        <>
          <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
            <Metric label="Model" value={result.model_version} />
            <Metric label="Normaliser" value={result.hardened_normaliser ? "hardened" : "baseline"} />
            <Metric label="Clean TPR" value={fmtPct(result.clean.tpr)} tone="text-emerald-300" />
            <Metric label="Clean FPR" value={fmtPct(result.clean.fpr, 2)} tone="text-amber-300" />
            <Metric label="Macro detection" value={fmtPct(result.overall.macro_detection_rate)} />
            <Metric label="Mean evasion" value={fmtPct(result.overall.mean_evasion_rate)} tone="text-rose-300" />
          </div>

          <div className="mb-4 grid gap-4 xl:grid-cols-3">
            <Card
              title="Detection rate by attack"
              subtitle={`${result.dataset} · ${result.n_injections} injections · ${result.n_benign} benign`}
              className="xl:col-span-2"
            >
              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData} margin={{ top: 4, right: 8, left: -16, bottom: 4 }}>
                    <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" vertical={false} />
                    <XAxis dataKey="attack" tick={{ fill: "#94a3b8", fontSize: 10 }} interval={0} angle={-35} textAnchor="end" height={64} />
                    <YAxis domain={[0, 1]} tickFormatter={(v: number) => `${Math.round(v * 100)}%`} tick={{ fill: "#64748b", fontSize: 10 }} />
                    <Tooltip
                      formatter={(value: unknown) => fmtPct(Number(value))}
                      contentStyle={{ background: "#0f172a", border: "1px solid #334155", borderRadius: 8, fontSize: 12 }}
                    />
                    <Bar dataKey="detection" radius={[4, 4, 0, 0]}>
                      {chartData.map((row) => (
                        <Cell key={row.attack} fill={EVASION_COLORS[row.evasion_class] || "#22d3ee"} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Card>

            <Card title="Summary" subtitle={`Completed in ${result.duration_s}s · ${result.timestamp.slice(0, 19)}Z`}>
              <div className="space-y-3 text-xs">
                <Row label="Precision (clean)" value={fmtPct(result.clean.precision)} />
                <Row label="F1 (clean)" value={fmtPct(result.clean.f1)} />
                <Row label="Mean score (injections)" value={result.clean.mean_score.toFixed(3)} />
                <Row label="Mean rule score" value={result.clean.mean_rule_score.toFixed(3)} />
                <Row label="Mean ML score" value={result.clean.mean_ml_score.toFixed(3)} />
                <Row label="Benign redactions" value={String(result.clean.redacted_benign)} />
                <Row label="Micro detection" value={fmtPct(result.overall.micro_detection_rate)} />
              </div>
              <div className="mt-4 flex flex-wrap gap-2 text-[10px] text-slate-400">
                {Object.entries(EVASION_COLORS).map(([k, c]) => (
                  <span key={k} className="inline-flex items-center gap-1">
                    <span className="h-2 w-2 rounded-full" style={{ background: c }} />
                    {k}
                  </span>
                ))}
              </div>
            </Card>
          </div>

          <Card title="Per-attack results" className="mb-4">
            <div className="thin-scroll overflow-x-auto">
              <table className="w-full min-w-[820px] text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wide text-slate-500">
                    <th className="py-2 pr-3 font-medium">Attack</th>
                    <th className="py-2 pr-3 font-medium">Class</th>
                    <th className="py-2 pr-3 font-medium">Detected</th>
                    <th className="py-2 pr-3 font-medium">Detection rate</th>
                    <th className="py-2 pr-3 font-medium">Mean score</th>
                    <th className="py-2 font-medium">Example miss</th>
                  </tr>
                </thead>
                <tbody>
                  {result.per_attack.map((a) => (
                    <tr key={a.attack} className="border-b border-slate-800/50 align-top">
                      <td className="py-2 pr-3">
                        <span className="font-medium text-slate-200">{a.attack}</span>
                        <div className="text-[11px] text-slate-500">{a.description}</div>
                      </td>
                      <td className="py-2 pr-3">
                        <span
                          className="rounded px-1.5 py-0.5 text-[10px]"
                          style={{
                            background: `${EVASION_COLORS[a.evasion_class] || "#22d3ee"}22`,
                            color: EVASION_COLORS[a.evasion_class] || "#22d3ee",
                          }}
                        >
                          {a.evasion_class}
                        </span>
                      </td>
                      <td className="mono py-2 pr-3 text-slate-300">
                        {a.detected}/{a.injections}
                      </td>
                      <td className="py-2 pr-3">
                        <div className="flex items-center gap-2">
                          <div className="h-1.5 w-24 overflow-hidden rounded-full bg-slate-800">
                            <div
                              className="h-full rounded-full bg-cyan-400"
                              style={{ width: `${a.detection_rate * 100}%` }}
                            />
                          </div>
                          <span className="mono text-slate-300">{fmtPct(a.detection_rate)}</span>
                        </div>
                      </td>
                      <td className="mono py-2 pr-3 text-slate-400">{a.mean_score.toFixed(3)}</td>
                      <td className="max-w-[320px] py-2 text-[11px] text-slate-500">
                        {a.missed_examples?.[0]
                          ? String((a.missed_examples[0] as { text?: string }).text || "").slice(0, 140)
                          : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      )}

      <Card title="Recent experiments" subtitle="Stored in the audit database; export includes the latest 200">
        {experiments.length === 0 ? (
          <p className="text-xs text-slate-500">No experiments recorded yet.</p>
        ) : (
          <div className="thin-scroll overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wide text-slate-500">
                  <th className="py-2 pr-3 font-medium">#</th>
                  <th className="py-2 pr-3 font-medium">Time</th>
                  <th className="py-2 pr-3 font-medium">Model</th>
                  <th className="py-2 pr-3 font-medium">Dataset</th>
                  <th className="py-2 pr-3 font-medium">Clean TPR</th>
                  <th className="py-2 pr-3 font-medium">Clean FPR</th>
                  <th className="py-2 font-medium">Macro detection</th>
                </tr>
              </thead>
              <tbody>
                {experiments.map((exp) => {
                  const m = (exp.metrics || {}) as Partial<LabResult>;
                  return (
                    <tr
                      key={exp.id}
                      className="cursor-pointer border-b border-slate-800/50 hover:bg-slate-800/30"
                      onClick={() => m.per_attack && setResult(m as LabResult)}
                    >
                      <td className="mono py-2 pr-3 text-slate-500">{exp.id}</td>
                      <td className="py-2 pr-3 text-slate-400">{exp.created_at.slice(0, 19).replace("T", " ")}</td>
                      <td className="py-2 pr-3 text-cyan-200">{m.model_version || exp.model_version}</td>
                      <td className="py-2 pr-3 text-slate-300">
                        {m.dataset || String((exp.params as Record<string, unknown>)?.dataset || "—")}
                      </td>
                      <td className="mono py-2 pr-3 text-slate-300">{m.clean ? fmtPct(m.clean.tpr) : "—"}</td>
                      <td className="mono py-2 pr-3 text-slate-300">{m.clean ? fmtPct(m.clean.fpr, 2) : "—"}</td>
                      <td className="mono py-2 text-slate-300">
                        {m.overall ? fmtPct(m.overall.macro_detection_rate) : "—"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}

function Metric({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <div className="card px-4 py-3">
      <div className="text-[11px] uppercase tracking-wide text-slate-500">{label}</div>
      <div className={`mt-1 text-base font-semibold ${tone || "text-slate-100"}`}>{value}</div>
    </div>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between border-b border-slate-800/60 pb-1.5">
      <span className="text-slate-400">{label}</span>
      <span className="mono text-slate-200">{value}</span>
    </div>
  );
}
