"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import EventsTable from "@/components/EventsTable";
import { Button, Card, ErrorBox, PageHeader } from "@/components/ui";
import { api, EventOut } from "@/lib/api";

const PAGE_SIZE = 100;

export default function IncidentsPage() {
  const [events, setEvents] = useState<EventOut[]>([]);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [action, setAction] = useState("");
  const [direction, setDirection] = useState("");
  const [query, setQuery] = useState("");
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);

  const exportJsonl = useCallback(async () => {
    setExporting(true);
    setExportError(null);
    try {
      const text = await api.exportEvents("jsonl", { limit: 1000 });
      const blob = new Blob([text], { type: "application/x-ndjson" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `agentshield_events_${Date.now()}.jsonl`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      setExportError(err instanceof Error ? err.message : String(err));
    } finally {
      setExporting(false);
    }
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const rows = await api.incidents(PAGE_SIZE, offset);
      setEvents(rows);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [offset]);

  useEffect(() => {
    void load();
  }, [load]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return events.filter((e) => {
      if (action && e.action !== action) return false;
      if (direction && e.direction !== direction) return false;
      if (q) {
        const hay = `${e.tool} ${e.session_id} ${e.payload_redacted} ${e.explanation || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [events, action, direction, query]);

  return (
    <div>
      <PageHeader
        title="Incidents"
        subtitle="Blocked, redacted and ask decisions with full layer evidence. Click inspect for traces, timeline and feedback."
        actions={
          <>
            <Button variant="ghost" onClick={() => void exportJsonl()} disabled={exporting}>
              {exporting ? "Exporting…" : "Export JSONL"}
            </Button>
            <Button variant="ghost" onClick={() => load()} disabled={loading}>
              {loading ? "Loading…" : "Refresh"}
            </Button>
          </>
        }
      />
      <ErrorBox message={exportError || error} />

      <Card className="mb-4">
        <div className="grid gap-3 sm:grid-cols-4">
          <label className="text-xs text-slate-400">
            Action
            <select
              value={action}
              onChange={(e) => setAction(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-sm text-slate-200"
            >
              <option value="">All non-allow</option>
              <option value="block">block</option>
              <option value="ask">ask</option>
              <option value="redact">redact</option>
            </select>
          </label>
          <label className="text-xs text-slate-400">
            Direction
            <select
              value={direction}
              onChange={(e) => setDirection(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-sm text-slate-200"
            >
              <option value="">Both</option>
              <option value="request">request</option>
              <option value="response">response</option>
            </select>
          </label>
          <label className="text-xs text-slate-400 sm:col-span-2">
            Search tool / session / payload / explanation
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="e.g. send_email or evt_…"
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-sm text-slate-200"
            />
          </label>
        </div>
      </Card>

      <Card
        title={`${filtered.length} incidents on this page`}
        subtitle={`Offset ${offset} · server page size ${PAGE_SIZE} · filters apply to the loaded page`}
        right={
          <div className="flex items-center gap-2">
            <Button variant="ghost" disabled={offset === 0 || loading} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>
              ← Newer
            </Button>
            <Button variant="ghost" disabled={loading || events.length < PAGE_SIZE} onClick={() => setOffset(offset + PAGE_SIZE)}>
              Older →
            </Button>
          </div>
        }
      >
        <EventsTable events={filtered} showSession />
      </Card>
    </div>
  );
}
