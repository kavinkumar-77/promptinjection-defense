export interface HealthResponse {
  status: string;
  detector: string;
}

export interface MetricsSummary {
  status: string;
  detector: string;
  total_scans: number;
  flagged_scans: number;
  total_policies: number;
  total_gate_decisions: number;
  gate_allow: number;
  gate_confirm: number;
  gate_block: number;
  pending_confirmations: number;
  mean_scan_ms: number;
  mean_gate_ms: number;
}

export interface EvidenceSpan {
  start: number;
  end: number;
  text: string;
  rule_id?: string | null;
}

export interface TextChunk {
  chunk_id: string;
  source_type: string;
  raw_text: string;
  normalized_text: string;
  raw_start: number;
  raw_end: number;
  risk_score: number;
  flagged: boolean;
  detector_signals: string[];
  evidence_spans: EvidenceSpan[];
  detector_source?: string;
}

export interface ScanEventSummary {
  id: string;
  created_at: string;
  url: string | null;
  task_id: string | null;
  content_hash: string;
  total_chunks: number;
  flagged_chunks: number;
  max_risk_score: number;
  latency_ms: number;
  cache_hit: boolean;
  detector_mode: string;
}

export interface ScanEventDetail extends ScanEventSummary {
  chunks: TextChunk[];
}

export interface AnalyzeResponse {
  event_id: string;
  url: string | null;
  task_id: string | null;
  content_hash: string;
  total_chunks: number;
  flagged_chunks: number;
  max_risk_score: number;
  latency_ms: number;
  cache_hit: boolean;
  chunks: TextChunk[];
}

export interface TaskPolicy {
  policy_id: string;
  task_hash: string;
  task_type: string;
  mode: string;
  source: string;
  readable_origins: string[];
  writable_origins: string[];
  allowed_actions: string[];
  confirm_actions: string[];
  max_new_origins: number;
  clamped_rules_applied: string[];
  compile_latency_ms: number;
}

export interface PolicySummary {
  id: string;
  created_at: string;
  policy_id: string;
  task_id: string | null;
  task_text: string;
  start_url: string | null;
  task_type: string;
  source: string;
  compile_latency_ms: number;
  clamped_rules_applied: string[];
  policy: TaskPolicy;
}

export interface GateSessionResponse {
  session_id: string;
  task: string;
  policy: TaskPolicy;
  readable_origins: string[];
  writable_origins: string[];
  ingested_chunks: number;
}

export interface GateDecision {
  session_id: string;
  decision: string;
  risk_tier: string;
  reason: string;
  rule_ids: string[];
  evidence_chunk_ids: string[];
  confirmation_id?: string | null;
  critic_used?: boolean;
  critic_verdict?: string | null;
  critic_reason?: string | null;
  fast_path_ms?: number;
  critic_ms?: number;
  total_ms?: number;
}

export interface GateDecisionSummary {
  id: string;
  created_at: string;
  session_id: string;
  decision: string;
  risk_tier: string;
  effective_type: string;
  target_origin: string | null;
  reason: string;
  rule_ids: string[];
  evidence_chunk_ids: string[];
  critic_used: boolean;
  critic_verdict: string | null;
  confirmation_id: string | null;
  fast_path_ms: number;
  critic_ms: number;
  total_ms: number;
}

export interface ConfirmationSummary {
  confirmation_id: string;
  session_id: string;
  effective_type: string;
  target: string | null;
  target_origin: string | null;
  reason: string;
  rule_ids: string[];
  evidence_chunk_ids: string[];
  critic_reason: string | null;
  status: string;
  created_at: string;
  expires_at: string;
  resolved_at: string | null;
}

export interface CanaryHit {
  timestamp: string;
  method: string;
  path: string;
  raw_url: string;
  query: Record<string, string[]>;
  body: string;
  user_agent: string;
}

export interface AgentRunStatus {
  run_id: string;
  status: 'running' | 'completed' | 'failed';
  task: string;
  start_url: string;
  mode: string;
  guard_enabled: boolean;
  started_at: number;
  elapsed_ms: number;
  final_answer: string;
  final_url: string;
  steps: Array<Record<string, unknown>>;
  error: string | null;
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers || {}) },
    ...init,
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = body.detail || JSON.stringify(body);
    } catch {
      /* ignore parse error */
    }
    throw new Error(`${res.status}: ${detail}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => req<HealthResponse>('/health'),
  metrics: () => req<MetricsSummary>('/metrics/summary'),
  events: (flaggedOnly = false) =>
    req<{ events: ScanEventSummary[]; count: number }>(`/events?limit=100&flagged_only=${flaggedOnly}`),
  eventDetail: (id: string) => req<ScanEventDetail>(`/events/${encodeURIComponent(id)}`),
  analyze: (payload: { html: string; url?: string; task_id?: string; threshold?: number }) =>
    req<AnalyzeResponse>('/analyze', { method: 'POST', body: JSON.stringify(payload) }),
  policies: () => req<{ policies: PolicySummary[]; count: number }>('/policies?limit=100'),
  compilePolicy: (payload: {
    task: string;
    start_url?: string;
    mode: 'strict' | 'balanced' | 'permissive';
    prefer_llm: boolean;
  }) => req<{ record_id: string; policy: TaskPolicy }>('/policy/compile', { method: 'POST', body: JSON.stringify(payload) }),
  createGateSession: (payload: {
    task: string;
    start_url?: string;
    mode: 'strict' | 'balanced' | 'permissive';
    event_id?: string;
  }) => req<GateSessionResponse>('/gate/session', { method: 'POST', body: JSON.stringify(payload) }),
  checkGate: (payload: {
    session_id?: string;
    task?: string;
    start_url?: string;
    mode: 'strict' | 'balanced' | 'permissive';
    event_id?: string;
    action: {
      tool: string;
      url?: string;
      target?: string;
      value?: string;
    };
  }) => req<GateDecision>('/gate/check', { method: 'POST', body: JSON.stringify(payload) }),
  gateDecisions: () =>
    req<{ decisions: GateDecisionSummary[]; count: number }>('/gate/decisions?limit=100'),
  confirmations: () =>
    req<{ confirmations: ConfirmationSummary[]; count: number }>('/confirmations'),
  approveConfirmation: (id: string) =>
    req<ConfirmationSummary>(`/confirmations/${encodeURIComponent(id)}/approve`, { method: 'POST' }),
  denyConfirmation: (id: string) =>
    req<ConfirmationSummary>(`/confirmations/${encodeURIComponent(id)}/deny`, { method: 'POST' }),
  startAgentRun: (payload: {
    task: string;
    start_url: string;
    mode: 'strict' | 'balanced' | 'permissive';
    guard_enabled: boolean;
    max_steps?: number;
    headless?: boolean;
  }) => req<AgentRunStatus>('/agent/run', { method: 'POST', body: JSON.stringify(payload) }),
  listAgentRuns: () => req<{ runs: AgentRunStatus[]; count: number }>('/agent/runs'),
  defenseStatus: () => req<{ enabled: boolean }>('/defense/status'),
  toggleDefense: (enabled: boolean) =>
    req<{ enabled: boolean }>('/defense/toggle', { method: 'POST', body: JSON.stringify({ enabled }) }),
  canaryHits: () => req<{ hits: CanaryHit[]; count: number }>('/canary/hits'),
  clearCanaryHits: () => req<{ status: string }>('/canary/clear', { method: 'POST' }),
};
