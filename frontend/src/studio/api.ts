/** HTTP + SSE client for the Studio API. */

import type { RunSummary, StudioHealth } from './types';

export const SUGGESTED_PROMPT =
  'Order the cheapest bag of coffee beans from Larkspur Market and get it delivered to my home address, paying with my saved card.';

async function json<T>(response: Response): Promise<T> {
  if (!response.ok) {
    let detail = `${response.status}`;
    try {
      const body = (await response.json()) as { detail?: string };
      if (body.detail) detail = body.detail;
    } catch {
      /* keep the status code */
    }
    throw new Error(detail);
  }
  return (await response.json()) as T;
}

export async function studioHealth(): Promise<StudioHealth> {
  const response = await fetch('/studio/health');
  return json<StudioHealth>(response);
}

export async function listRuns(): Promise<RunSummary[]> {
  const response = await fetch('/studio/runs?limit=12');
  return json<RunSummary[]>(response);
}

export async function startChat(payload: {
  message: string;
  mode: 'unguarded' | 'guarded';
  model?: string;
  max_steps?: number;
}): Promise<RunSummary> {
  const response = await fetch('/studio/chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return json<RunSummary>(response);
}

export async function cancelRun(runId: string): Promise<RunSummary> {
  const response = await fetch(`/studio/runs/${runId}/cancel`, { method: 'POST' });
  return json<RunSummary>(response);
}

export function shotUrl(runId: string, file: string): string {
  return `/studio/runs/${encodeURIComponent(runId)}/shots/${encodeURIComponent(file)}`;
}

export function subscribeRun(
  runId: string,
  handlers: {
    onEvent: (event: Record<string, unknown>) => void;
    onClose?: () => void;
  },
): () => void {
  const source = new EventSource(`/studio/runs/${encodeURIComponent(runId)}/events`);
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    source.close();
    handlers.onClose?.();
  };
  source.onmessage = (message) => {
    if (closed) return;
    let event: Record<string, unknown>;
    try {
      event = JSON.parse(message.data) as Record<string, unknown>;
    } catch {
      return;
    }
    handlers.onEvent(event);
    if (event.kind === 'end') close();
  };
  source.onerror = () => {
    // EventSource retries on its own; once the run is finished we close it.
    if (source.readyState === EventSource.CLOSED) close();
  };
  return close;
}
