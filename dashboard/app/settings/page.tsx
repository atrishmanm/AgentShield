"use client";

import { useCallback, useEffect, useState } from "react";
import { Button, Card, ErrorBox, PageHeader } from "@/components/ui";
import { api, Health, IntegrationGuide, LLMStatus, SettingsInfo } from "@/lib/api";

export default function SettingsPage() {
  const [settings, setSettings] = useState<SettingsInfo | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [guide, setGuide] = useState<IntegrationGuide | null>(null);
  const [llm, setLlm] = useState<LLMStatus | null>(null);
  const [llmChecking, setLlmChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState<string | null>(null);

  const loadLlm = useCallback(async (force = false) => {
    setLlmChecking(true);
    try {
      setLlm(await api.llmStatus(force));
    } catch {
      setLlm(null);
    } finally {
      setLlmChecking(false);
    }
  }, []);

  useEffect(() => {
    const load = async () => {
      try {
        const [s, h, g] = await Promise.all([api.settings(), api.health(), api.integrationGuide()]);
        setSettings(s);
        setHealth(h);
        setGuide(g);
        setError(null);
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
      void loadLlm();
    };
    void load();
  }, [loadLlm]);

  const copy = async (value: string, key: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(key);
      setTimeout(() => setCopied(null), 1500);
    } catch {
      /* clipboard unavailable */
    }
  };

  return (
    <div>
      <PageHeader
        title="Settings"
        subtitle="Read-only runtime configuration reported by the AgentShield API. Change values via AGENTSHIELD_* environment variables."
      />
      <ErrorBox message={error} />

      {!settings ? (
        <p className="text-sm text-slate-400">Loading settings…</p>
      ) : (
        <div className="grid gap-4 xl:grid-cols-2">
          <Card title="Runtime" subtitle={`API base: ${guide?.base_url || "via dashboard server proxy"}`}>
            <dl className="grid grid-cols-2 gap-3 text-sm">
              <Info label="Mode" value={settings.mode} />
              <Info label="ML model" value={settings.ml_model_version} />
              <Info label="Database" value={settings.database} />
              <Info label="MCP upstream" value={settings.mcp_upstream_configured ? "configured" : "direct demo tools"} />
              <Info label="API version" value={health?.version || "—"} />
              <Info label="Active policy" value={health?.policy || "—"} />
              <Info
                label="API auth"
                value={
                  settings.auth_enabled
                    ? settings.auth_configured
                      ? "API key required"
                      : "required — no keys configured (401)"
                    : "disabled (explicit)"
                }
              />
              <Info label="Webhook alerts" value={settings.webhook_configured ? "configured" : "disabled"} />
              <Info label="Lineage persistence" value={settings.lineage_persist ? "database" : "memory only"} />
            </dl>
          </Card>

          <Card title="Decision thresholds" subtitle="Weighted layer scores are combined with noisy-OR">
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
              {Object.entries(settings.thresholds).map(([k, v]) => (
                <Info key={k} label={k.replace(/_/g, " ")} value={Number(v).toFixed(2)} />
              ))}
            </div>
            <p className="mt-3 text-xs leading-relaxed text-slate-500">
              hard block decisions score 1.0 immediately; otherwise the final score is combined from rule, ML and
              sequence layers and compared against the response/request block thresholds, then ask threshold.
              In monitor mode the enforcement action is logged as a shadow action while traffic is allowed.
            </p>
          </Card>

          <Card title="Integrations" subtitle="Point your agent runtime or MCP client at these endpoints">
            <div className="space-y-2">
              {Object.entries(settings.integrations).map(([k, value]) => {
                const isPath = value.startsWith("/");
                const target = isPath ? `${guide?.base_url || ""}${value}` : value;
                return (
                  <div key={k} className="flex items-center justify-between gap-3 rounded-lg border border-slate-800 px-3 py-2">
                    <div className="min-w-0">
                      <div className="text-xs text-slate-400">
                        {k.replace(/_/g, " ")}
                        {!isPath && <span className="ml-1 text-slate-600">(run locally)</span>}
                      </div>
                      <div className="mono truncate text-xs text-cyan-200">{target}</div>
                    </div>
                    <button
                      onClick={() => copy(target, k)}
                      className="shrink-0 rounded-md border border-slate-700 px-2 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
                    >
                      {copied === k ? "copied" : "copy"}
                    </button>
                  </div>
                );
              })}
            </div>
          </Card>

          <Card
            title="LLM routing"
            subtitle="Local Ollama (Qwen 1.5B) is tried first; OpenRouter free models are the fallback."
            right={
              <Button variant="ghost" onClick={() => void loadLlm(true)} disabled={llmChecking}>
                {llmChecking ? "Probing…" : "Probe now"}
              </Button>
            }
          >
            <div className="mb-3 rounded-lg border border-slate-800 px-3 py-2 text-xs">
              <span className="text-slate-400">Active provider: </span>
              <span className="mono text-cyan-200">
                {llm?.available ? `${llm.active} · ${llm.active_model}` : llmChecking ? "probing…" : "none reachable"}
              </span>
              {llm?.last_error && (
                <div className="mt-1 break-words text-[11px] text-rose-300">last error: {llm.last_error}</div>
              )}
            </div>
            <div className="space-y-2">
              {(llm?.providers || []).map((p) => (
                <div key={p.name} className="rounded-lg border border-slate-800 px-3 py-2">
                  <div className="flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-slate-200">{p.label || p.name}</div>
                      <div className="mono truncate text-[11px] text-slate-500">
                        {p.base_url} · {p.model}
                      </div>
                    </div>
                    <span
                      className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase ring-1 ${
                        p.available
                          ? "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30"
                          : "bg-slate-700/40 text-slate-400 ring-slate-600/40"
                      }`}
                    >
                      {p.available === undefined ? "configured" : p.available ? "available" : "offline"}
                    </span>
                  </div>
                  {p.detail && <div className="mt-1 text-[11px] leading-relaxed text-slate-500">{p.detail}</div>}
                </div>
              ))}
              {llm && !llm.providers.length && (
                <p className="text-xs text-slate-500">No LLM providers configured.</p>
              )}
            </div>
            <p className="mt-3 text-[11px] leading-relaxed text-slate-500">
              Local model setup: install Ollama, run <span className="mono text-slate-300">ollama pull qwen2.5:1.5b</span>,
              then keep <span className="mono text-slate-300">ollama serve</span> running. Override with{" "}
              <span className="mono text-slate-300">AGENTSHIELD_LLM_PROVIDER</span>,{" "}
              <span className="mono text-slate-300">AGENTSHIELD_OLLAMA_MODEL</span>,{" "}
              <span className="mono text-slate-300">AGENTSHIELD_OLLAMA_BASE_URL</span> or{" "}
              <span className="mono text-slate-300">AGENTSHIELD_OPENROUTER_API_KEY</span>.
            </p>
          </Card>

          <Card title="Policy tool inventory" subtitle="From the active policy YAML">
            <ToolList title="Demo tools" items={settings.demo_tools} tone="text-cyan-200" />
            <ToolList title="Sensitive tools (approval escalated)" items={settings.sensitive_tools} tone="text-violet-200" />
            <ToolList title="Untrusted tools (outputs inspected)" items={settings.untrusted_tools} tone="text-amber-200" />
          </Card>
        </div>
      )}
    </div>
  );
}

function Info({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-[11px] uppercase tracking-wide text-slate-500">{label}</dt>
      <dd className="mono mt-0.5 break-words text-xs text-slate-200">{value}</dd>
    </div>
  );
}

function ToolList({ title, items, tone }: { title: string; items: string[]; tone: string }) {
  return (
    <div className="mb-3 last:mb-0">
      <div className="mb-1.5 text-xs text-slate-400">{title}</div>
      <div className="flex flex-wrap gap-1.5">
        {items.length ? (
          items.map((tool) => (
            <span key={tool} className={`mono rounded bg-slate-800 px-2 py-0.5 text-[11px] ${tone}`}>
              {tool}
            </span>
          ))
        ) : (
          <span className="text-xs text-slate-600">none</span>
        )}
      </div>
    </div>
  );
}
