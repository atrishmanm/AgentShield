"use client";

import Link from "next/link";
import { ActionBadge, Empty, ScoreBar } from "@/components/ui";
import { EventOut, fmtTime } from "@/lib/api";

export default function EventsTable({
  events,
  showSession = false,
  compact = false,
}: {
  events: EventOut[];
  showSession?: boolean;
  compact?: boolean;
}) {
  if (!events.length) return <Empty>No events recorded yet.</Empty>;
  return (
    <div className="thin-scroll overflow-x-auto">
      <table className="w-full min-w-[760px] text-left text-xs">
        <thead>
          <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wide text-slate-500">
            <th className="py-2 pr-3 font-medium">Time</th>
            <th className="py-2 pr-3 font-medium">Action</th>
            <th className="py-2 pr-3 font-medium">Direction</th>
            <th className="py-2 pr-3 font-medium">Tool</th>
            <th className="py-2 pr-3 font-medium">Score</th>
            <th className="py-2 pr-3 font-medium">Layers</th>
            {showSession && <th className="py-2 pr-3 font-medium">Session</th>}
            <th className="py-2 pr-3 font-medium">Payload</th>
            <th className="py-2 font-medium" />
          </tr>
        </thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.id} className="border-b border-slate-800/50 align-top hover:bg-slate-800/25">
              <td className="mono whitespace-nowrap py-2 pr-3 text-slate-400">{fmtTime(e.ts)}</td>
              <td className="py-2 pr-3">
                <ActionBadge action={e.action} />
              </td>
              <td className="py-2 pr-3 text-slate-300">{e.direction}</td>
              <td className="mono py-2 pr-3 text-cyan-200">{e.tool}</td>
              <td className="py-2 pr-3">
                <ScoreBar score={e.final_score} />
              </td>
              <td className="py-2 pr-3">
                <div className="flex flex-wrap gap-1">
                  {Object.entries(e.layers || {}).map(([layer, score]) =>
                    score > 0 ? (
                      <span
                        key={layer}
                        className="mono rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300"
                        title={`${layer}: ${score}`}
                      >
                        {layer[0].toUpperCase()} {Number(score).toFixed(2)}
                      </span>
                    ) : null,
                  )}
                </div>
              </td>
              {showSession && (
                <td className="mono py-2 pr-3 text-[11px] text-slate-500">{e.session_id.slice(0, 12)}</td>
              )}
              <td className="max-w-[340px] py-2 pr-3">
                <div className={compact ? "truncate text-slate-300" : "line-clamp-2 break-words text-slate-300"}>
                  {e.payload_redacted?.slice(0, 240) || "—"}
                </div>
              </td>
              <td className="whitespace-nowrap py-2 text-right">
                <Link href={`/incidents/${e.id}`} className="text-cyan-300 hover:text-cyan-200">
                  inspect →
                </Link>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
