"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import EventsTable from "@/components/EventsTable";
import { Card, ErrorBox, PageHeader } from "@/components/ui";
import {
  api,
  EventOut,
  fmtPct,
  Stats,
  StreamPayload,
  subscribeStream,
} from "@/lib/api";

const LAYER_COLORS = ["#22d3ee", "#818cf8", "#f59e0b", "#f472b6", "#34d399"];

export default function LiveMonitorPage() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [events, setEvents] = useState<EventOut[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [live, setLive] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const [s, e] = await Promise.all([api.stats(), api.events({ limit: 80 })]);
      setStats(s);
      setEvents(e);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = setInterval(refresh, 15_000);
    return () => clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    const unsubscribe = subscribeStream((payload: StreamPayload) => {
      if (payload.type === "event" && "event" in payload && payload.event) {
        const incoming = payload.event as EventOut;
        setLive(true);
        setEvents((prev) => [incoming, ...prev.filter((p) => p.id !== incoming.id)].slice(0, 80));
      }
      if (payload.type === "policy_updated") {
        void refresh();
      }
    });
    return unsubscribe;
  }, [refresh]);

  const chartData = (stats?.detections_over_time || []).map((row) => ({
    minute: row.minute.slice(11),
    allow: row.allow,
    block: row.block,
    redact: row.redact,
    ask: row.ask,
  }));

  return (
    <div>
      <PageHeader
        title="Live Monitor"
        subtitle="Real-time inspection of every tool call and tool result passing through the AgentShield proxy."
        actions={
          <span className="inline-flex items-center gap-2 rounded-full border border-slate-700 bg-slate-900/60 px-3 py-1 text-xs text-slate-300">
            <span className={`h-2 w-2 rounded-full ${live ? "bg-emerald-400 animate-pulse" : "bg-slate-600"}`} />
            {live ? "SSE streaming" : "polling / SSE ready"}
          </span>
        }
      />
      <ErrorBox message={error} />

      <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
        <Stat label="Total events" value={stats ? String(stats.total_requests) : "—"} />
        <Stat label="Allowed" value={stats ? String(stats.allowed) : "—"} tone="text-emerald-300" />
        <Stat label="Blocked" value={stats ? String(stats.blocked) : "—"} tone="text-rose-300" />
        <Stat label="Redacted" value={stats ? String(stats.redacted) : "—"} tone="text-amber-300" />
        <Stat label="Block rate" value={stats ? fmtPct(stats.block_rate) : "—"} />
        <Stat
          label="Latency p50 / p95"
          value={stats ? `${stats.p50_latency_ms.toFixed(1)} / ${stats.p95_latency_ms.toFixed(1)} ms` : "—"}
        />
      </div>

      <div className="mb-4 grid gap-4 xl:grid-cols-3">
        <Card title="Detections over time" subtitle="Last 60 one-minute buckets (24h window)" className="xl:col-span-2">
          {chartData.length ? (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chartData} margin={{ top: 4, right: 8, left: -20, bottom: 0 }}>
                  <defs>
                    <linearGradient id="allowFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#34d399" stopOpacity={0.5} />
                      <stop offset="100%" stopColor="#34d399" stopOpacity={0.02} />
                    </linearGradient>
                    <linearGradient id="blockFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#fb7185" stopOpacity={0.55} />
                      <stop offset="100%" stopColor="#fb7185" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
                  <XAxis dataKey="minute" tick={{ fill: "#64748b", fontSize: 10 }} />
                  <YAxis allowDecimals={false} tick={{ fill: "#64748b", fontSize: 10 }} />
                  <Tooltip
                    contentStyle={{ background: "#0f172a", border: "1px solid #334155", borderRadius: 8, fontSize: 12 }}
                  />
                  <Area type="monotone" dataKey="allow" stroke="#34d399" fill="url(#allowFill)" strokeWidth={2} />
                  <Area type="monotone" dataKey="block" stroke="#fb7185" fill="url(#blockFill)" strokeWidth={2} />
                  <Area type="monotone" dataKey="ask" stroke="#a78bfa" fill="transparent" strokeWidth={1.5} />
                  <Area type="monotone" dataKey="redact" stroke="#fbbf24" fill="transparent" strokeWidth={1.5} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-56 items-center justify-center text-sm text-slate-500">
              No traffic yet — send a request to /v1/tool-result to populate the timeline.
            </div>
          )}
          <div className="mt-2 flex flex-wrap gap-4 text-[11px] text-slate-400">
            <LegendDot color="#34d399" label="allow" />
            <LegendDot color="#fb7185" label="block" />
            <LegendDot color="#fbbf24" label="redact" />
            <LegendDot color="#a78bfa" label="ask" />
          </div>
        </Card>

        <Card title="Triggered layers" subtitle="Detections with triggered=true, all time">
          {(stats?.top_layers?.length ?? 0) > 0 ? (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={stats?.top_layers || []}
                  layout="vertical"
                  margin={{ top: 4, right: 16, left: 4, bottom: 0 }}
                >
                  <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" horizontal={false} />
                  <XAxis type="number" allowDecimals={false} tick={{ fill: "#64748b", fontSize: 10 }} />
                  <YAxis type="category" dataKey="layer" width={68} tick={{ fill: "#94a3b8", fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{ background: "#0f172a", border: "1px solid #334155", borderRadius: 8, fontSize: 12 }}
                  />
                  <Bar dataKey="count" radius={[0, 4, 4, 0]}>
                    {(stats?.top_layers || []).map((row, idx) => (
                      <Cell key={row.layer} fill={LAYER_COLORS[idx % LAYER_COLORS.length]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex h-56 items-center justify-center text-sm text-slate-500">
              No layer detections yet.
            </div>
          )}
        </Card>
      </div>

      <Card
        title="Recent events"
        subtitle="Newest first — updates live over Server-Sent Events when the proxy inspects a payload"
      >
        <EventsTable events={events} compact />
      </Card>
    </div>
  );
}

function Stat({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <div className="card px-4 py-3">
      <div className="text-[11px] uppercase tracking-wide text-slate-500">{label}</div>
      <div className={`mt-1 text-lg font-semibold ${tone || "text-slate-100"}`}>{value}</div>
    </div>
  );
}

function LegendDot({ color, label }: { color: string; label: string }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className="h-2 w-2 rounded-full" style={{ background: color }} />
      {label}
    </span>
  );
}
