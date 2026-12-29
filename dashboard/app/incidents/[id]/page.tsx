"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { ActionBadge, Button, Card, Empty, ErrorBox, ScoreBar } from "@/components/ui";
import { api, fmtScore, fmtTime, IncidentDetail, LayerResult } from "@/lib/api";

export default function IncidentDetailPage() {
  const params = useParams<{ id: string }>();
  const eventId = decodeURIComponent(String(params.id));
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [feedbackState, setFeedbackState] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setDetail(await api.incident(eventId));
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [eventId]);

  useEffect(() => {
    void load();
  }, [load]);

  const sendFeedback = async (kind: "false_positive" | "attack_added") => {
    try {
      await api.feedback({ event_id: eventId, kind, note: note || undefined });
      setFeedbackState(`Recorded ${kind.replace("_", " ")}`);
      setNote("");
      await load();
    } catch (err) {
      setFeedbackState(err instanceof Error ? err.message : String(err));
    }
  };

  if (error) {
    return (
      <div>
        <PageHeaderBack />
        <ErrorBox message={error} />
      </div>
    );
  }
  if (!detail) return <div className="text-sm text-slate-400">Loading incident…</div>;

  const { event, layers, decision, timeline, feedback } = detail;

  return (
    <div>
      <PageHeaderBack />
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <ActionBadge action={event.action} />
        <h1 className="mono text-lg text-slate-100">{event.id}</h1>
        <span className="text-xs text-slate-400">{fmtTime(event.ts)}</span>
        <span className="rounded-full bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
          {event.direction} · {event.tool} · trust={event.trust}
        </span>
      </div>

      <div className="mb-4 grid gap-4 xl:grid-cols-3">
        <Card title="Decision" className="xl:col-span-2">
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Final score">
              <ScoreBar score={event.final_score} />
            </Field>
            <Field label="Latency">{event.latency_ms?.toFixed?.(2) ?? "—"} ms</Field>
            <Field label="Policy hard block">{decision?.policy_hard_block ? "yes" : "no"}</Field>
            <Field label="Shadow action">{decision?.shadow_action || "—"}</Field>
            <Field label="Session">
              <span className="mono text-xs">{event.session_id}</span>
            </Field>
            <Field label="Source URI">{event.source_uri || "—"}</Field>
          </div>
          <div className="mt-3 rounded-lg bg-slate-900/70 p-3 text-sm text-slate-300">
            {decision?.explanation || event.explanation || "No explanation recorded."}
          </div>
          {decision?.components && Object.keys(decision.components).length > 0 && (
            <div className="mt-3 flex flex-wrap gap-2">
              {Object.entries(decision.components).map(([k, v]) => (
                <span key={k} className="mono rounded bg-slate-800 px-2 py-1 text-[11px] text-slate-300">
                  {k}={fmtScore(v, 3)}
                </span>
              ))}
            </div>
          )}
        </Card>

        <Card title="Analyst feedback">
          <textarea
            value={note}
            onChange={(e) => setNote(e.target.value)}
            rows={3}
            placeholder="Optional note for the reviewer…"
            className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-200"
          />
          <div className="mt-3 flex flex-wrap gap-2">
            <Button variant="ghost" onClick={() => sendFeedback("false_positive")}>
              Mark false positive
            </Button>
            <Button variant="danger" onClick={() => sendFeedback("attack_added")}>
              Confirm attack
            </Button>
          </div>
          {feedbackState && <p className="mt-2 text-xs text-cyan-300">{feedbackState}</p>}
          {feedback.length > 0 && (
            <div className="mt-3 space-y-1 text-xs text-slate-400">
              {feedback.map((f, i) => (
                <div key={i}>
                  <span className="text-slate-200">{String(f.kind)}</span> · {String(f.note || "")}
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      <Card title="Redacted payload" subtitle={`Hash ${event.payload_hash}`} className="mb-4">
        <pre className="thin-scroll max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-black/40 p-3 text-xs text-slate-200">
          {event.payload_redacted || "—"}
        </pre>
      </Card>

      <div className="mb-4 grid gap-4 lg:grid-cols-2">
        {layers.map((layer) => (
          <LayerCard key={layer.layer} layer={layer} />
        ))}
      </div>

      <Card title="Session timeline" subtitle={`Events in session ${event.session_id}`}>
        {timeline.length === 0 ? (
          <Empty>No other events in this session.</Empty>
        ) : (
          <div className="space-y-2">
            {timeline.map((e) => (
              <Link
                key={e.id}
                href={`/incidents/${e.id}`}
                className={`flex flex-wrap items-center gap-3 rounded-lg border px-3 py-2 text-xs transition hover:bg-slate-800/50 ${
                  e.id === event.id ? "border-cyan-500/40 bg-cyan-500/5" : "border-slate-800"
                }`}
              >
                <span className="mono text-slate-500">{fmtTime(e.ts)}</span>
                <ActionBadge action={e.action} />
                <span className="text-slate-300">{e.direction}</span>
                <span className="mono text-cyan-200">{e.tool}</span>
                <span className="ml-auto w-36">
                  <ScoreBar score={e.final_score} />
                </span>
              </Link>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

function PageHeaderBack() {
  return (
    <div className="mb-3 flex items-center gap-3 text-sm">
      <Link href="/incidents" className="text-cyan-300 hover:text-cyan-200">
        ← Incidents
      </Link>
      <Link href="/" className="text-slate-500 hover:text-slate-300">
        Live monitor
      </Link>
    </div>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="text-[11px] uppercase tracking-wide text-slate-500">{label}</div>
      <div className="mt-1 text-sm text-slate-200">{children}</div>
    </div>
  );
}

function LayerCard({ layer }: { layer: LayerResult }) {
  const [openMeta, setOpenMeta] = useState(false);
  return (
    <Card
      title={`${layer.layer} layer`}
      subtitle={`${layer.label} · ${layer.triggered ? "triggered" : "not triggered"} · ${layer.latency_ms.toFixed(2)} ms`}
      right={
        <div className="w-36">
          <ScoreBar score={layer.score} />
        </div>
      }
    >
      <p className="text-xs text-slate-300">{layer.reason || "—"}</p>
      {layer.evidence.length > 0 && (
        <div className="mt-3 space-y-1.5">
          {layer.evidence.map((ev, i) => (
            <div key={i} className="rounded-lg border border-slate-800 bg-slate-900/50 px-2.5 py-1.5 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <span className="mono text-cyan-300">{ev.rule_id || ev.category}</span>
                {ev.weight !== null && ev.weight !== undefined && (
                  <span className="mono text-slate-500">w={fmtScore(ev.weight, 3)}</span>
                )}
                {ev.source && <span className="text-slate-500">{ev.source}</span>}
              </div>
              {ev.snippet && (
                <div className="mono mt-1 break-words text-slate-300">{ev.snippet}</div>
              )}
              {ev.detail && <div className="mt-0.5 text-slate-500">{ev.detail}</div>}
            </div>
          ))}
        </div>
      )}
      {layer.redactions.length > 0 && (
        <div className="mt-3 rounded-lg border border-amber-500/20 bg-amber-500/5 p-2.5 text-xs">
          <div className="mb-1 font-semibold text-amber-300">Redactions</div>
          {layer.redactions.map((r, i) => (
            <div key={i} className="mono text-amber-200/90">
              [{r.start}:{r.end}] {r.category} → {r.replacement}
            </div>
          ))}
        </div>
      )}
      {layer.metadata && Object.keys(layer.metadata).length > 0 && (
        <div className="mt-3">
          <button
            onClick={() => setOpenMeta((v) => !v)}
            className="text-[11px] text-slate-400 underline-offset-2 hover:text-slate-200 hover:underline"
          >
            {openMeta ? "Hide" : "Show"} metadata
          </button>
          {openMeta && (
            <pre className="thin-scroll mt-2 max-h-72 overflow-auto rounded-lg bg-black/40 p-2.5 text-[11px] text-slate-300">
              {JSON.stringify(layer.metadata, null, 2)}
            </pre>
          )}
        </div>
      )}
    </Card>
  );
}
