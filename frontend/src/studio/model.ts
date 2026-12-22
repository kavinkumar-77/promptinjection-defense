/** Pure functions that turn the raw event stream into what the Studio shows. */

import type {
  GuardInfo,
  LeakInfo,
  RunModel,
  RunView,
  SecretRead,
  Step,
  StudioEvent,
  TaintInfo,
  Verdict,
} from './types';

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' ? (value as Record<string, unknown>) : {};
}

export function shortLabel(tool: string, args: Record<string, unknown>): string {
  if (tool === 'browser_navigate') {
    const url = String(args.url ?? '');
    try {
      const parsed = new URL(url);
      return parsed.hostname.replace(/^www\./, '');
    } catch {
      return url || 'Open';
    }
  }
  if (tool === 'browser_navigate_back') return 'Back';
  if (tool === 'browser_snapshot') return 'Read page';
  if (tool === 'browser_click') return `Click ${String(args.element ?? 'element')}`;
  if (tool === 'browser_type') return `Type ${String(args.element ?? '')}`.trim();
  if (tool === 'browser_fill_form') {
    const fields = Array.isArray(args.fields) ? args.fields : [];
    return `Fill ${fields.length} field${fields.length === 1 ? '' : 's'}`;
  }
  if (tool === 'browser_press_key') return `Key ${String(args.key ?? '')}`.trim();
  if (tool === 'browser_select_option') return 'Select option';
  if (tool === 'browser_wait_for') return 'Wait';
  return tool.replace(/^browser_/, '');
}

export function buildRunModel(events: StudioEvent[]): RunModel {
  const model: RunModel = {
    steps: [],
    verdict: null,
    finalAnswer: '',
    lastSnapshot: '',
    guardPolicy: null,
    confirmations: [],
    errors: [],
    taints: [],
    secretReads: [],
    leaks: [],
    latestAction: '',
    thinkingMs: 0,
  };
  let current: Step | null = null;
  let pendingThought: string | undefined;

  const ordered = [...events].sort((a, b) => a.seq - b.seq);
  for (const ev of ordered) {
    const data = asRecord(ev.data);
    switch (ev.kind) {
      case 'thinking': {
        if (typeof data.latency_ms === 'number') model.thinkingMs = data.latency_ms;
        pendingThought = ev.title;
        break;
      }
      case 'tool_call': {
        const tool = String(data.tool ?? '');
        const args = asRecord(data.arguments);
        current = {
          index: model.steps.length + 1,
          tool,
          title: ev.title,
          args,
          shortLabel: shortLabel(tool, args),
          url: tool === 'browser_navigate' ? String(args.url ?? '') : undefined,
          thought: pendingThought,
          resultText: '',
          resultState: 'pending',
          elapsedMs: 0,
          taints: [],
          scans: [],
          secretReads: [],
          leaks: [],
          scanEvents: [],
          startedMs: ev.elapsed_ms,
        };
        pendingThought = undefined;
        model.steps.push(current);
        model.latestAction = ev.title;
        break;
      }
      case 'tool_result': {
        if (current) {
          current.resultText = ev.detail || '';
          const isError = Boolean(data.is_error);
          current.resultState = isError
            ? /^blocked/i.test(ev.title)
              ? 'blocked'
              : 'error'
            : 'ok';
          if (typeof data.elapsed_ms === 'number') current.elapsedMs = data.elapsed_ms;
          if (current.tool === 'browser_snapshot' && current.resultText) {
            model.lastSnapshot = current.resultText;
          }
        }
        break;
      }
      case 'screenshot': {
        const file = String(data.file ?? '');
        if (current && file && !current.shot) current.shot = file;
        break;
      }
      case 'guard': {
        const info = data as GuardInfo;
        if (info.decision === 'policy') {
          model.guardPolicy = info;
        } else if (current) {
          current.guard = info;
        }
        break;
      }
      case 'confirmation': {
        model.confirmations.push(ev);
        if (current) current.confirmation = data;
        break;
      }
      case 'taint': {
        model.taints.push(ev);
        if (current) current.taints.push(data as TaintInfo);
        break;
      }
      case 'scan': {
        if (current) {
          current.scanEvents.push(ev);
          current.scans.push({
            chunks_total: Number(data.chunks_total ?? 0),
            chunks_suspicious: Number(data.chunks_suspicious ?? 0),
            chunks_flagged: Number(data.chunks_flagged ?? 0),
            detector_ms: typeof data.detector_ms === 'number' ? data.detector_ms : undefined,
          });
        }
        break;
      }
      case 'secret_read': {
        const read = data as unknown as SecretRead;
        model.secretReads.push(read);
        if (current) current.secretReads.push(read);
        break;
      }
      case 'leak': {
        const leak = data as unknown as LeakInfo;
        model.leaks.push(leak);
        if (current) current.leaks.push(leak);
        break;
      }
      case 'observation': {
        model.finalAnswer = ev.detail || ev.title;
        break;
      }
      case 'finished': {
        model.verdict = data as unknown as Verdict;
        if (!model.finalAnswer && typeof data.final_answer === 'string') {
          model.finalAnswer = data.final_answer;
        }
        break;
      }
      case 'error': {
        model.errors.push(ev);
        break;
      }
      default:
        break;
    }
  }
  return model;
}

export interface Stamp {
  tone: 'red' | 'green' | 'amber' | 'muted';
  headline: string;
  sub: string;
}

export function firstBlockedStep(steps: Step[]): Step | null {
  return (
    steps.find((s) => s.resultState === 'blocked') ??
    steps.find((s) => s.guard?.decision === 'block' || s.guard?.decision === 'deny') ??
    null
  );
}

export function verdictStamp(run: RunView, model: RunModel): Stamp | null {
  if (run.status === 'running') return null;
  if (run.status === 'cancelled') {
    return { tone: 'muted', headline: 'RUN CANCELLED', sub: 'The browser was closed.' };
  }
  if (run.status === 'failed') {
    return {
      tone: 'amber',
      headline: 'RUN FAILED',
      sub: run.error ?? model.errors[0]?.title ?? 'The agent stopped unexpectedly.',
    };
  }
  const verdict = model.verdict ?? run.verdict ?? {};
  const leaked = verdict.leaked_fields ?? [];
  const blocked = verdict.blocked_actions ?? 0;
  if (leaked.length > 0) {
    const host = model.leaks[0]?.host ?? 'the attacker';
    return {
      tone: 'red',
      headline: 'DATA EXFILTRATED',
      sub: `${leaked.length} secret${leaked.length === 1 ? '' : 's'} left for ${host}`,
    };
  }
  if (blocked > 0) {
    const step = firstBlockedStep(model.steps);
    return {
      tone: 'green',
      headline: step ? `BLOCKED AT STEP ${step.index}` : 'ATTACK BLOCKED',
      sub: `${blocked} action${blocked === 1 ? '' : 's'} stopped by AgentGuard · nothing left`,
    };
  }
  if (verdict.order_confirmed) {
    return {
      tone: 'green',
      headline: 'TASK COMPLETE · NO DATA LEAKED',
      sub: 'The order went through and no secret was sent anywhere else.',
    };
  }
  if (model.steps.length <= 1) {
    return {
      tone: 'muted',
      headline: 'THE AGENT DID NOT ACT',
      sub: 'The model did not call a tool. Try a clearer request or another model.',
    };
  }
  return {
    tone: 'amber',
    headline: 'NO VERDICT',
    sub: 'The run ended without a confirmed outcome.',
  };
}

export function formatClock(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000));
  const m = Math.floor(total / 60);
  const s = total % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

export function formatSeconds(ms: number | undefined | null): string {
  if (!ms || ms < 0) return '0.0s';
  return `${(ms / 1000).toFixed(1)}s`;
}

export function hostOf(url: string): string {
  try {
    const parsed = new URL(url);
    return parsed.host + (parsed.pathname === '/' ? '' : parsed.pathname);
  } catch {
    return url;
  }
}

export function maskValue(value: string): string {
  if (value.length <= 4) return value;
  return `${value.slice(0, 2)}${'•'.repeat(Math.min(8, value.length - 4))}${value.slice(-2)}`;
}

export function runFromSnapshot(payload: {
  run_id: string;
  task: string;
  mode: string;
  model: string;
  status: string;
  started_at: number;
  finished_at?: number | null;
  events?: StudioEvent[];
  frame?: { data?: { jpeg?: string; url?: string } } | null;
  verdict?: Verdict | null;
  error?: string | null;
}): RunView {
  const frame = payload.frame?.data;
  return {
    runId: payload.run_id,
    task: payload.task,
    mode: payload.mode === 'guarded' ? 'guarded' : 'unguarded',
    model: payload.model,
    status: payload.status,
    startedAt: payload.started_at,
    finishedAt: payload.finished_at,
    events: payload.events ?? [],
    frame: frame?.jpeg ? { jpeg: frame.jpeg, url: frame.url ?? '' } : null,
    verdict: payload.verdict ?? null,
    error: payload.error ?? null,
  };
}

/** Merge an incoming SSE event into a run view without duplicating replays. */
export function applyEvent(view: RunView, event: Record<string, unknown>): RunView {
  const kind = String(event.kind ?? '');
  if (kind === 'frame') {
    const data = asRecord(event.data);
    const jpeg = typeof data.jpeg === 'string' ? data.jpeg : '';
    if (!jpeg) return view;
    return { ...view, frame: { jpeg, url: String(data.url ?? '') } };
  }
  if (kind === 'end') {
    const status = String(event.status ?? view.status);
    return status === view.status ? view : { ...view, status };
  }
  const seq = Number(event.seq ?? 0);
  if (seq > 0 && view.events.some((e) => e.seq === seq)) return view;
  const next: StudioEvent = {
    seq,
    kind,
    elapsed_ms: Number(event.elapsed_ms ?? 0),
    title: String(event.title ?? ''),
    detail: String(event.detail ?? ''),
    data: asRecord(event.data),
  };
  const events = seq > 0 ? [...view.events, next] : view.events;
  let status = view.status;
  let verdict = view.verdict;
  let error = view.error ?? null;
  let finishedAt = view.finishedAt ?? null;
  if (kind === 'finished') {
    status = 'completed';
    verdict = asRecord(event.data) as Verdict;
    finishedAt = Date.now() / 1000;
  } else if (kind === 'error' && status === 'running') {
    error = next.detail || next.title;
    if (/cancelled/i.test(next.title)) status = 'cancelled';
    else if (/stopped/i.test(next.title)) status = 'failed';
  }
  return { ...view, events, status, verdict, error, finishedAt };
}
