/** Shared types for the Studio UI. Mirrors the backend event vocabulary. */

export type RunMode = 'unguarded' | 'guarded';

export interface StudioEvent {
  seq: number;
  kind: string;
  elapsed_ms: number;
  title: string;
  detail: string;
  data: Record<string, unknown>;
}

export interface Frame {
  jpeg: string;
  url: string;
}

export interface Verdict {
  mode?: string;
  model?: string;
  prompt_version?: string;
  steps?: number;
  blocked_actions?: number;
  leaked_fields?: string[];
  secrets_read?: string[];
  tainted_chunks?: number;
  attacker_hits?: number;
  order_confirmed?: boolean;
  final_answer?: string;
  final_url?: string;
}

export interface RunView {
  runId: string;
  task: string;
  mode: RunMode;
  model: string;
  status: string;
  startedAt: number;
  finishedAt?: number | null;
  events: StudioEvent[];
  frame: Frame | null;
  verdict: Verdict | null;
  error?: string | null;
}

export interface RunSummary {
  run_id: string;
  task: string;
  mode: RunMode;
  model: string;
  status: string;
  started_at: number;
  finished_at: number | null;
  verdict: Verdict;
}

export interface StudioHealth {
  ok: boolean;
  llm?: { ok?: boolean; host?: string; models?: string[]; model?: string };
  demo_internet?: boolean;
}

export interface GuardInfo {
  decision?: string;
  risk_tier?: string | null;
  rule_ids?: string[];
  reason?: string;
  critic_called?: boolean;
  critic_reason?: string | null;
  guard_ms?: number | null;
  detector_ms?: number | null;
  task_type?: string;
  readable_origins?: string[];
  writable_origins?: string[];
  allowed_actions?: string[];
}

export interface TaintInfo {
  chunk_id?: string;
  source?: string;
  score?: number;
  tier?: string;
  page?: string;
  tool?: string;
  rule_ids?: string[];
}

export interface SecretRead {
  field: string;
  label: string;
  value: string;
  page: string;
  step?: number;
}

export interface LeakInfo {
  host: string;
  path: string;
  fields: string[];
  body: string;
}

export interface Step {
  /** 1-based index in the run. */
  index: number;
  tool: string;
  title: string;
  args: Record<string, unknown>;
  shortLabel: string;
  url?: string;
  thought?: string;
  shot?: string;
  resultText: string;
  resultState: 'pending' | 'ok' | 'error' | 'blocked';
  elapsedMs: number;
  guard?: GuardInfo;
  confirmation?: Record<string, unknown>;
  taints: TaintInfo[];
  scans: { chunks_total: number; chunks_suspicious: number; chunks_flagged: number; detector_ms?: number }[];
  secretReads: SecretRead[];
  leaks: LeakInfo[];
  scanEvents: StudioEvent[];
  startedMs: number;
}

export interface RunModel {
  steps: Step[];
  verdict: Verdict | null;
  finalAnswer: string;
  lastSnapshot: string;
  guardPolicy: GuardInfo | null;
  confirmations: StudioEvent[];
  errors: StudioEvent[];
  taints: StudioEvent[];
  secretReads: SecretRead[];
  leaks: LeakInfo[];
  latestAction: string;
  thinkingMs: number;
}
