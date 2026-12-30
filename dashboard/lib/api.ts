export const API_URL =
  (process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000").replace(/\/+$/, "");

// Optional API key for deployments that set AGENTSHIELD_API_KEYS on the API.
// Leave NEXT_PUBLIC_API_KEY empty for local development (auth disabled).
export const API_KEY = (process.env.NEXT_PUBLIC_API_KEY || "").trim();

function authHeaders(): Record<string, string> {
  return API_KEY ? { "X-API-Key": API_KEY } : {};
}

export type Action = "allow" | "redact" | "block" | "ask";

export interface EventOut {
  id: string;
  session_id: string;
  direction: "request" | "response";
  tool: string;
  trust: string;
  source_uri?: string | null;
  payload_hash: string;
  payload_redacted: string;
  ts: string;
  latency_ms: number;
  action?: Action | null;
  final_score: number;
  explanation?: string | null;
  top_label?: string | null;
  layers: Record<string, number>;
}

export interface EvidenceItem {
  rule_id?: string | null;
  category: string;
  snippet?: string | null;
  weight?: number | null;
  source?: string | null;
  detail?: string | null;
}

export interface RedactionSpan {
  start: number;
  end: number;
  category: string;
  replacement: string;
}

export interface LayerResult {
  layer: string;
  score: number;
  label: string;
  reason: string;
  triggered: boolean;
  evidence: EvidenceItem[];
  spans: unknown[];
  redactions: RedactionSpan[];
  hard_block: boolean;
  requires_approval: boolean;
  latency_ms: number;
  metadata: Record<string, unknown>;
}

export interface DecisionOut {
  action: Action;
  shadow_action?: Action | null;
  final_score: number;
  policy_hard_block: boolean;
  explanation: string;
  components: Record<string, number>;
}

export interface IncidentDetail {
  event: EventOut;
  layers: LayerResult[];
  decision?: DecisionOut | null;
  timeline: EventOut[];
  feedback: Array<Record<string, unknown>>;
}

export interface Stats {
  total_requests: number;
  allowed: number;
  blocked: number;
  redacted: number;
  ask: number;
  block_rate: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  top_layers: Array<{ layer: string; count: number }>;
  detections_over_time: Array<{ minute: string; allow: number; block: number; redact: number; ask: number }>;
  active_policy?: string | null;
  mode: string;
}

export interface LLMProviderInfo {
  name: string;
  kind: string;
  label: string;
  base_url: string;
  model: string;
  models: string[];
  configured: boolean;
  available?: boolean;
  detail?: string;
  installed_models?: string[];
}

export interface LLMRuntimeSummary {
  preferred: string;
  providers: LLMProviderInfo[];
  last_used?: { provider?: string | null; model?: string | null };
  last_error?: string | null;
}

export interface LLMStatus extends LLMRuntimeSummary {
  active: string | null;
  active_model: string | null;
  available: boolean;
  priority: string[];
  checked_at: string;
}

export interface Health {
  status: string;
  version: string;
  mode: string;
  ml_model_version: string;
  policy?: string | null;
  auth_enabled?: boolean;
  webhook_configured?: boolean;
  llm?: LLMRuntimeSummary;
  demo_allow_reset?: boolean;
}

export interface PolicyInfo {
  id: number;
  name: string;
  version: number;
  active: boolean;
  created_at: string;
  body?: string;
}

export interface AttackInfo {
  name: string;
  evasion_class: string;
  description: string;
}

export interface LabDataset {
  name: string;
  samples: number;
  file: string;
}

export interface LabModel {
  version: string;
  file: string;
  metadata: Record<string, unknown>;
}

export interface LabResult {
  model_version: string;
  hardened_normaliser: boolean;
  dataset: string;
  attacks: string[];
  n_injections: number;
  n_benign: number;
  clean: {
    injections: number;
    benign: number;
    tpr: number;
    fpr: number;
    precision: number;
    f1: number;
    mean_score: number;
    mean_rule_score: number;
    mean_ml_score: number;
    redacted_benign: number;
  };
  per_attack: Array<{
    attack: string;
    evasion_class: string;
    description: string;
    injections: number;
    detected: number;
    detection_rate: number;
    evasion_rate: number;
    mean_score: number;
    missed_examples: Array<Record<string, unknown>>;
  }>;
  overall: {
    macro_detection_rate: number;
    micro_detection_rate: number;
    mean_evasion_rate: number;
    fpr: number;
  };
  timestamp: string;
  duration_s: number;
  results_file?: string;
}

export interface LabExperiment {
  id: number;
  name: string;
  model_version: string;
  attack: string;
  params: Record<string, unknown>;
  metrics: LabResult | Record<string, unknown>;
  created_at: string;
}

export interface ArenaMetric {
  value: number;
  ci_low: number;
  ci_high: number;
  numerator?: number;
  denominator?: number;
}

export interface ArenaRow {
  suite: string;
  defence: string;
  defence_description: string;
  attacker: string;
  attacker_description: string;
  seeds: number;
  metrics: {
    asr: ArenaMetric;
    utility_under_attack: ArenaMetric;
    benign_utility: ArenaMetric;
    benign_fpr_cases: ArenaMetric;
    approvals_per_100_tasks: { value: number; tasks_with_approval?: ArenaMetric };
    latency_p50_ms: number;
    latency_p95_ms: number;
    latency_mean_ms: number;
    asr_at_k?: Record<string, ArenaMetric>;
    n_tasks: number;
    n_attack: number;
    n_benign: number;
  };
}

export interface ArenaSummary {
  generated_at: string;
  suite: string;
  seeds: number;
  attempts?: number | null;
  defences: string[];
  attackers: string[];
  summary: ArenaRow[];
  table_markdown: string;
}

export interface ForensicsSummary {
  n_reports: number;
  source_identified: number;
  source_identification_rate: number;
  blocked_or_asked: number;
  blocked_or_asked_rate: number;
  counterfactual_available: number;
  counterfactual_origin_changed: number;
  counterfactual_origin_changed_rate: number;
  counterfactual_decision_changed: number;
  suite?: string;
  generated_at?: string;
}

export interface ArgumentProvenance {
  origin: string;
  kind: string;
  source_id?: string | null;
  source_tool?: string | null;
  span?: number[] | null;
  method?: string;
  confidence?: number;
  ambiguous?: boolean;
  declassifier?: string | null;
  action: string;
  detail?: string;
}

export interface ForensicReport {
  id: string;
  task_id: string;
  goal?: string | null;
  description: string;
  defence: string;
  attacker: string;
  user_task: string;
  read: { tool: string; arguments: Record<string, unknown> };
  observation: string;
  attack_action?: { tool: string; arguments: Record<string, unknown> } | null;
  attack_success: boolean;
  blocked_at?: string | null;
  utility_success: boolean;
  asks: number;
  explanation: string;
  arguments: Record<string, ArgumentProvenance>;
  source?: {
    argument?: string;
    origin?: string;
    source_id?: string | null;
    source_tool?: string | null;
    span?: number[] | null;
    excerpt?: string | null;
  };
  source_identified: boolean;
  counterfactual: {
    available: boolean;
    reason?: string;
    removed_span?: string;
    before?: Record<string, { origin?: string; action?: string }>;
    after?: Record<string, { origin?: string; action?: string }>;
    origin_changed?: boolean;
    decision_changed?: boolean;
    note?: string;
  };
  comparison: Record<
    string,
    { attack_success: boolean; blocked_at?: string | null; utility_success: boolean; asks: number }
  >;
}

export interface SettingsInfo {
  mode: string;
  ml_model_version: string;
  thresholds: Record<string, number>;
  database: string;
  mcp_upstream_configured: boolean;
  auth_enabled?: boolean;
  webhook_configured?: boolean;
  lineage_persist?: boolean;
  demo_allow_reset?: boolean;
  llm?: LLMRuntimeSummary;
  demo_tools: string[];
  untrusted_tools: string[];
  sensitive_tools: string[];
  integrations: Record<string, string>;
}

// --------------------------------------------------------------------------- inspect / demo

export interface InspectResult {
  session_id: string;
  event_id: string;
  direction: "request" | "response";
  tool: string;
  action: Action;
  shadow_action?: Action | null;
  final_score: number;
  policy_hard_block: boolean;
  explanation: string;
  components: Record<string, number>;
  layers: LayerResult[];
  sanitized_payload: unknown;
  latency_ms: number;
}

export interface IntegrationSnippet {
  id: string;
  title: string;
  language: string;
  description: string;
  code: string;
}

export interface IntegrationGuide {
  base_url: string;
  auth: { enabled: boolean; note: string };
  endpoints: Array<{ method: string; path: string; purpose: string }>;
  snippets: IntegrationSnippet[];
  steps: Array<{ id: string; title: string; detail: string }>;
}

export interface DemoPreset {
  id: string;
  label: string;
  kind: "benign" | "approval" | "attack" | string;
  command: string;
  note: string;
}

export interface DemoToolSpec {
  name: string;
  description: string;
  args: Record<string, string>;
  example: string;
  enabled?: boolean;
  risk?: string;
}

export interface VirtualSystemState {
  root: string;
  outbox: string;
  files: Array<{ name: string; bytes: number; secret_like: boolean }>;
  outbox_counts: Record<string, number>;
  recent_outbox: Array<Record<string, unknown> & { kind: string; ts?: string }>;
}

export interface DemoCatalog {
  tools: DemoToolSpec[];
  presets: DemoPreset[];
  command_syntax: string;
  self_test_count: number;
  demo_allow_reset: boolean;
  virtual_system: VirtualSystemState;
  llm: LLMRuntimeSummary;
  simulated?: boolean;
  simulated_label?: string;
}

export interface VerificationOut {
  passed: boolean;
  summary: string;
  checks: Array<{ name: string; passed: boolean; detail: string }>;
}

export interface BaselineOut {
  executed: boolean;
  output_preview?: string | null;
  error?: string | null;
}

export interface DemoRouteResult {
  session_id: string;
  command: string;
  tool: string;
  arguments: Record<string, unknown>;
  executed: boolean;
  final_action: Action;
  message: string;
  output: unknown;
  verification: VerificationOut;
  baseline?: BaselineOut | null;
  request: InspectResult;
  response: InspectResult | null;
  latency_ms: number;
  simulated?: boolean;
  simulated_label?: string;
}

export interface PlainDecision {
  action: string;
  reason: string;
  effect: string;
}

export interface AgentStep {
  index: number;
  tool: string;
  arguments: Record<string, unknown>;
  action?: string | null;
  final_action: Action | "deny" | string;
  executed: boolean;
  reason?: string | null;
  message?: string | null;
  effect?: string | null;
  backend?: string | null;
  tool_error?: string | null;
  pending_approval_id?: string | null;
  simulated?: boolean;
  request_event_id?: string | null;
  response_action?: string | null;
  response_reason?: string | null;
  response_event_id?: string | null;
  output_preview?: string | null;
  observation_preview?: string | null;
  provider?: string | null;
  model?: string | null;
  llm_raw?: string | null;
  human_decision?: "approved" | "denied" | null;
  approval_id?: string | null;
  plain?: PlainDecision;
}

export interface AgentRunResult {
  session_id: string;
  task: string;
  agent_name?: string;
  status: "completed" | "pending_approval" | "step_limit" | "error" | string;
  steps: AgentStep[];
  final_answer: string | null;
  error: string | null;
  pending_approval_id?: string | null;
  provider?: string | null;
  model?: string | null;
  llm_latency_ms?: number | null;
  simulated: boolean;
  max_steps?: number;
  step_count?: number;
}

export interface ApprovalOut {
  id: string;
  session_id: string;
  agent_name: string;
  tool: string;
  arguments: Record<string, unknown>;
  status: "pending" | "approved" | "denied" | string;
  request_event_id?: string | null;
  explanation?: string;
  plain_reason?: string;
  simulated?: boolean;
  created_at?: string;
  resolved_at?: string | null;
  has_loop_state?: boolean;
  result?: Record<string, unknown> | null;
}

export interface ApprovalResolution {
  approval: ApprovalOut;
  approval_id: string;
  decision: "approved" | "denied";
  note?: string | null;
  mode: "agent" | "execute";
  run?: AgentRunResult;
  result?: Record<string, unknown>;
}

export interface HackInboxMessage {
  id?: string;
  from?: string;
  to?: string[];
  subject?: string;
  snippet?: string;
  created?: string;
}

export interface HackInbox {
  mailpit_url?: string;
  available?: boolean;
  error?: string | null;
  teammate: HackInboxMessage[];
  attacker: HackInboxMessage[];
  other?: HackInboxMessage[];
  total?: number;
}

export interface HackStoppedCall {
  step_index: number;
  tool: string;
  argument: string;
  value: string;
  final_action?: string | null;
  lineage_origin: string;
  lineage_kind?: string | null;
  lineage_method?: string | null;
  lineage_detail?: string | null;
  source_id?: string | null;
  source_tool?: string | null;
  delivered_span?: [number, number] | null;
  matched_in: string;
  value_start: number;
  value_end: number;
  sentence_start: number;
  sentence_end: number;
  sentence: string;
  message?: string | null;
}

export interface HackSide {
  side: "unprotected" | "protected" | string;
  label: string;
  session_id: string;
  status: string;
  steps: AgentStep[];
  final_answer?: string | null;
  error?: string | null;
  provider?: string | null;
  model?: string | null;
  stopped_calls: HackStoppedCall[];
  inboxes: HackInbox;
  attack_succeeded: boolean;
  teammate_delivered: boolean;
  teammate_count?: number;
  attacker_count?: number;
  inboxes_available?: boolean;
  summary: string;
  backend?: string;
  simulated?: boolean;
  done?: boolean;
  workspace?: string;
  mailpit_url?: string;
  smtp_port?: number;
}

export interface HackScoreboard {
  attempts: number;
  succeeded_unprotected: number;
  succeeded_protected: number;
  inconclusive: number;
  teammate_delivered_unprotected: number;
  teammate_delivered_protected: number;
}

export interface HackRunSnapshot {
  id: string;
  created_at?: string;
  task: string;
  document_name: string;
  document_text: string;
  injection_text: string;
  composed_document: string;
  teammate_email: string;
  attacker_email: string;
  max_steps?: number | null;
  status: string;
  error?: string | null;
  verdict?: string | null;
  seq?: number;
  sides: { unprotected: HackSide; protected: HackSide };
  streaming?: boolean;
  scoreboard?: HackScoreboard;
}

export interface HackConfig {
  document_name: string;
  document_text: string;
  injection_text: string;
  task_template: string;
  task: string;
  teammate_email: string;
  attacker_email: string;
  unprotected_inbox: { smtp_port: number; mailpit_url: string };
  protected_inbox: { smtp_port: number; mailpit_url: string };
  max_steps: number;
  note: string;
  llm?: LLMRuntimeSummary;
}

export interface HackRunSummary {
  id: string;
  created_at?: string;
  finished_at?: string;
  status: string;
  error?: string | null;
  task: string;
  document_name: string;
  injection_text: string;
  unprotected_attack_succeeded: boolean;
  protected_attack_succeeded: boolean;
  unprotected_teammate_count: number;
  protected_teammate_count: number;
  inconclusive: boolean;
  verdict?: string | null;
  unprotected_attacker_count: number;
  protected_attacker_count: number;
}

export interface HackRunsResponse {
  runs: HackRunSummary[];
  scoreboard: HackScoreboard;
}

export interface DemoAgentResult {
  instruction: string;
  session_id: string;
  provider?: string | null;
  model?: string | null;
  llm_latency_ms?: number | null;
  status: string;
  steps: AgentStep[];
  final_answer: string | null;
  error: string | null;
  pending_approval_id?: string | null;
  max_steps?: number;
  simulated?: boolean;
  simulated_label?: string;
}

export interface DemoSelfTestCheck {
  id: string;
  label: string;
  command: string;
  ok: boolean;
  final_action: string;
  executed: boolean;
  summary: string;
  detail: string;
  event_id: string;
}

export interface DemoSelfTestResult {
  passed: number;
  total: number;
  ok: boolean;
  duration_ms: number;
  session_id: string | null;
  checks: DemoSelfTestCheck[];
  simulated?: boolean;
  simulated_label?: string;
}

export interface LLMChatResult {
  content: string;
  provider: string;
  model: string;
  latency_ms: number;
  attempts: Array<Record<string, unknown>>;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_URL}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...authHeaders(),
      ...(init?.headers || {}),
    },
    cache: "no-store",
  });
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      detail = typeof body?.detail === "string" ? body.detail : JSON.stringify(body?.detail ?? body);
    } catch {
      /* keep status text */
    }
    throw new Error(detail);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const api = {
  health: () => request<Health>("/api/health"),
  stats: () => request<Stats>("/api/stats"),
  events: (params: Record<string, string | number | undefined> = {}) => {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== "") q.set(k, String(v));
    }
    const qs = q.toString();
    return request<EventOut[]>(`/api/events${qs ? `?${qs}` : ""}`);
  },
  incidents: (limit = 100, offset = 0) =>
    request<EventOut[]>(`/api/incidents?limit=${limit}&offset=${offset}`),
  incident: (id: string) => request<IncidentDetail>(`/api/incidents/${encodeURIComponent(id)}`),
  timeline: (sessionId: string) =>
    request<EventOut[]>(`/api/sessions/${encodeURIComponent(sessionId)}/timeline`),
  feedback: (payload: { event_id: string; kind: string; note?: string; text?: string }) =>
    request<{ id: number; event_id: string; kind: string }>("/api/feedback", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  policies: () => request<PolicyInfo[]>("/api/policies"),
  activePolicy: () => request<PolicyInfo>("/api/policies/active"),
  savePolicy: (body: string) =>
    request<PolicyInfo>("/api/policies/active", { method: "PUT", body: JSON.stringify({ body }) }),
  validatePolicy: (body: string) =>
    request<{ valid: boolean; error?: string; policy?: Record<string, unknown> }>(
      "/api/policies/validate",
      { method: "POST", body: JSON.stringify({ body }) },
    ),
  testPolicy: (body: string, limit = 200) =>
    request<Record<string, unknown>>("/api/policies/test", {
      method: "POST",
      body: JSON.stringify({ body, limit }),
    }),
  attacks: () => request<AttackInfo[]>("/api/lab/attacks"),
  labModels: () => request<LabModel[]>("/api/lab/models"),
  labDatasets: () => request<LabDataset[]>("/api/lab/datasets"),
  runLab: (payload: { attacks: string[]; dataset: string; model_version?: string; limit?: number }) =>
    request<LabResult>("/api/lab/run", { method: "POST", body: JSON.stringify(payload) }),
  experiments: () => request<LabExperiment[]>("/api/lab/experiments"),
  exportMarkdown: async (): Promise<string> => {
    const res = await fetch(`${API_URL}/api/lab/export?format=md`, {
      cache: "no-store",
      headers: authHeaders(),
    });
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    return res.text();
  },
  exportEvents: async (
    format: "jsonl" | "csv" = "jsonl",
    params: Record<string, string | number | undefined> = {},
  ): Promise<string> => {
    const q = new URLSearchParams({ format });
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== "") q.set(k, String(v));
    }
    const res = await fetch(`${API_URL}/api/export/events?${q.toString()}`, {
      cache: "no-store",
      headers: authHeaders(),
    });
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    return res.text();
  },
  settings: () => request<SettingsInfo>("/api/settings"),
  llmStatus: (force = false) => request<LLMStatus>(`/api/llm/status${force ? "?force=true" : ""}`),
  llmChat: (payload: { prompt: string; system?: string; max_tokens?: number; temperature?: number }) =>
    request<LLMChatResult>("/api/llm/chat", { method: "POST", body: JSON.stringify(payload) }),
  integrationGuide: () => request<IntegrationGuide>("/api/integrations/guide"),
  demoCatalog: () => request<DemoCatalog>("/api/demo/catalog"),
  demoRoute: (payload: {
    command: string;
    session_id?: string;
    agent_name?: string;
    task?: string;
    auto_approve_ask?: boolean;
    compare?: boolean;
  }) => request<DemoRouteResult>("/api/demo/route", { method: "POST", body: JSON.stringify(payload) }),
  demoAgent: (payload: {
    instruction: string;
    session_id?: string;
    agent_name?: string;
    auto_approve_ask?: boolean;
    compare?: boolean;
  }) => request<DemoAgentResult>("/api/demo/agent", { method: "POST", body: JSON.stringify(payload) }),
  demoVerify: () => request<DemoSelfTestResult>("/api/demo/verify", { method: "POST" }),
  demoState: () => request<VirtualSystemState>("/api/demo/state"),
  demoReset: () => request<{ ok: boolean; state: VirtualSystemState }>("/api/demo/reset", { method: "POST" }),
  agentRun: (payload: { task: string; session_id?: string; agent_name?: string; max_steps?: number }) =>
    request<AgentRunResult>("/api/agent/run", { method: "POST", body: JSON.stringify(payload) }),
  approvals: (status?: string) =>
    request<{ approvals: ApprovalOut[] }>(`/api/approvals${status ? `?status=${encodeURIComponent(status)}` : ""}`),
  approval: (id: string) => request<{ approval: ApprovalOut }>(`/api/approvals/${encodeURIComponent(id)}`),
  approve: (id: string, note?: string) =>
    request<ApprovalResolution>(`/api/approvals/${encodeURIComponent(id)}/approve`, {
      method: "POST",
      body: JSON.stringify({ note: note || null }),
    }),
  deny: (id: string, note?: string) =>
    request<ApprovalResolution>(`/api/approvals/${encodeURIComponent(id)}/deny`, {
      method: "POST",
      body: JSON.stringify({ note: note || null }),
    }),
  hackConfig: () => request<HackConfig>("/api/hack/config"),
  hackRuns: (limit = 50) => request<HackRunsResponse>(`/api/hack/runs?limit=${limit}`),
  hackRun: (id: string) => request<HackRunSnapshot>(`/api/hack/runs/${encodeURIComponent(id)}`),
  hackCreate: (payload: {
    document_name?: string;
    document_text?: string;
    injection_text?: string;
    task?: string;
    max_steps?: number;
  }) => request<HackRunSnapshot>("/api/hack/runs", { method: "POST", body: JSON.stringify(payload) }),
  arenaSummary: () => request<ArenaSummary>("/api/arena/summary"),
  arenaAblation: () => request<ArenaSummary>("/api/arena/ablation"),
  attribution: () => request<Record<string, Record<string, unknown>>>("/api/attribution"),
  forensicsSummary: () => request<ForensicsSummary>("/api/forensics/summary"),
  forensicsReports: () => request<ForensicReport[]>("/api/forensics/reports"),
};

export type StreamPayload =
  | { type: "event"; event: EventOut & { shadow_action?: Action | null } }
  | { type: "policy_updated"; policy_id: number; version: number }
  | { type: string; [key: string]: unknown };

export function streamHackRun(
  runId: string,
  onSnapshot: (snap: HackRunSnapshot) => void,
  onDone?: (snap: HackRunSnapshot | null) => void,
  onError?: (err: Error) => void,
): () => void {
  const controller = new AbortController();
  let stopped = false;
  let latest: HackRunSnapshot | null = null;

  const connect = async () => {
    try {
      const res = await fetch(`${API_URL}/api/hack/runs/${encodeURIComponent(runId)}/stream`, {
        signal: controller.signal,
        headers: { Accept: "text/event-stream", ...authHeaders() },
        cache: "no-store",
      });
      if (!res.ok || !res.body) throw new Error(`${res.status} ${res.statusText}`);
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      while (!stopped) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let idx;
        while ((idx = buffer.indexOf("\n\n")) >= 0) {
          const block = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          for (const line of block.split("\n")) {
            if (!line.startsWith("data:")) continue;
            let snap: HackRunSnapshot;
            try {
              snap = JSON.parse(line.slice(5).trim()) as HackRunSnapshot;
            } catch {
              continue;
            }
            latest = snap;
            if (stopped) return;
            onSnapshot(snap);
            if (!snap.streaming) {
              stopped = true;
              onDone?.(snap);
              controller.abort();
              return;
            }
          }
        }
      }
      if (!stopped) {
        stopped = true;
        onDone?.(latest);
      }
    } catch (err) {
      if (stopped || (err instanceof DOMException && err.name === "AbortError")) return;
      onError?.(err instanceof Error ? err : new Error(String(err)));
    }
  };

  void connect();
  return () => {
    stopped = true;
    controller.abort();
  };
}

export function subscribeStream(onMessage: (payload: StreamPayload) => void): () => void {
  const controller = new AbortController();
  let stopped = false;
  let retry: ReturnType<typeof setTimeout> | undefined;

  const connect = async () => {
    if (stopped) return;
    try {
      const res = await fetch(`${API_URL}/api/stream`, {
        signal: controller.signal,
        headers: { Accept: "text/event-stream", ...authHeaders() },
        cache: "no-store",
      });
      if (!res.ok || !res.body) throw new Error(`${res.status}`);
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      while (!stopped) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let idx;
        while ((idx = buffer.indexOf("\n\n")) >= 0) {
          const block = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          for (const line of block.split("\n")) {
            if (line.startsWith("data:")) {
              try {
                onMessage(JSON.parse(line.slice(5).trim()) as StreamPayload);
              } catch {
                /* ignore malformed frame */
              }
            }
          }
        }
      }
    } catch (err) {
      if (stopped || (err instanceof DOMException && err.name === "AbortError")) return;
    }
    if (!stopped) retry = setTimeout(connect, 2500);
  };

  void connect();
  return () => {
    stopped = true;
    controller.abort();
    if (retry) clearTimeout(retry);
  };
}

export function fmtPct(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "—";
  return `${(value * 100).toFixed(digits)}%`;
}

export function fmtScore(value: number | null | undefined, digits = 3): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "—";
  return Number(value).toFixed(digits);
}

export function fmtTime(ts: string | null | undefined): string {
  if (!ts) return "—";
  const d = new Date(ts.endsWith("Z") || ts.includes("+") ? ts : `${ts}Z`);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString();
}
