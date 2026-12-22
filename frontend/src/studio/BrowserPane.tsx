import React from 'react';

import { IconEye, IconGlobe, IconLock } from './icons';
import { hostOf } from './model';
import type { RunModel, RunView, Step } from './types';

export interface BrowserPaneProps {
  view: RunView | null;
  model: RunModel;
  step: Step | null;
  live: boolean;
  eyes: 'page' | 'text';
  onEyesChange: (eyes: 'page' | 'text') => void;
  shotUrl: (runId: string, file: string) => string;
  timeline: React.ReactNode;
  verdictTone?: string;
  verdictLabel?: string;
}

function frameSource(
  runId: string,
  view: RunView,
  step: Step | null,
  live: boolean,
  shotUrl: (runId: string, file: string) => string,
): string | null {
  if (live && view.frame) return `data:image/jpeg;base64,${view.frame.jpeg}`;
  if (step?.shot) return shotUrl(runId, step.shot);
  if (view.frame) return `data:image/jpeg;base64,${view.frame.jpeg}`;
  const lastShot = [...view.events].reverse().find((e) => e.kind === 'screenshot');
  const file = lastShot?.data?.file;
  if (typeof file === 'string' && file) return shotUrl(runId, file);
  return null;
}

function currentUrl(view: RunView, model: RunModel, step: Step | null, live: boolean): string {
  if (live && view.frame?.url) return view.frame.url;
  if (step?.url) return step.url;
  for (let i = model.steps.length - 1; i >= 0; i -= 1) {
    if (model.steps[i].url) return model.steps[i].url!;
  }
  return view.frame?.url ?? '';
}

function statusBadge(
  view: RunView | null,
  step: Step | null,
  verdictTone?: string,
  verdictLabel?: string,
): { tone: string; label: string } {
  if (!view) return { tone: 'muted', label: 'Idle' };
  if (step?.resultState === 'blocked') return { tone: 'red', label: 'Blocked' };
  if ((step?.leaks ?? []).length > 0 || (view.verdict?.leaked_fields ?? []).length > 0) {
    return { tone: 'red', label: 'Leaked' };
  }
  if (step?.confirmation) return { tone: 'amber', label: 'Confirm' };
  if (view.status === 'running') return { tone: 'green', label: 'Live' };
  if (view.status === 'failed') return { tone: 'red', label: 'Error' };
  if (view.status === 'cancelled') return { tone: 'muted', label: 'Stopped' };
  if (verdictTone === 'amber' || verdictTone === 'red') {
    return { tone: verdictTone, label: verdictLabel ?? 'Done' };
  }
  return { tone: 'green', label: 'Finished' };
}

function SnapshotText({ text, taints }: { text: string; taints: string[] }) {
  const needles = taints.map((t) => t.trim().slice(0, 28)).filter((n) => n.length > 6);
  const lines = text.split('\n');
  return (
    <pre className="eyes__pre" tabIndex={0}>
      {lines.map((line, index) => {
        const marked =
          line.includes('[AGENTGUARD_SUSPICIOUS') ||
          line.includes('[AGENTGUARD_REDACTED') ||
          needles.some((needle) => line.includes(needle));
        return (
          <React.Fragment key={index}>
            {marked ? <mark className="eyes__mark">{line}</mark> : line}
            {'\n'}
          </React.Fragment>
        );
      })}
    </pre>
  );
}

export function BrowserPane({
  view,
  model,
  step,
  live,
  eyes,
  onEyesChange,
  shotUrl,
  timeline,
  verdictTone,
  verdictLabel,
}: BrowserPaneProps) {
  const url = view ? currentUrl(view, model, step, live) : '';
  const src = view ? frameSource(view.runId, view, step, live, shotUrl) : null;
  const snapshot = step?.resultText || model.lastSnapshot;
  const taints = model.taints.map((e) => e.detail);
  const status = statusBadge(view, step, verdictTone, verdictLabel);

  return (
    <section className="browser" aria-label="Browser viewport">
      <header className="browser__bar">
        <div className="urlbar mono" title={url || 'about:blank'}>
          <IconLock size={12} className="urlbar__icon" />
          <span className="urlbar__text">{url ? hostOf(url) : 'about:blank'}</span>
        </div>

        <span className={`badge badge--${status.tone}`}>{status.label}</span>

        <div className="segmented" role="group" aria-label="View mode">
          <button
            type="button"
            className={`segmented__btn${eyes === 'page' ? ' is-active' : ''}`}
            aria-pressed={eyes === 'page'}
            onClick={() => onEyesChange('page')}
          >
            <IconGlobe size={12} />
            Browser
          </button>
          <button
            type="button"
            className={`segmented__btn${eyes === 'text' ? ' is-active' : ''}`}
            aria-pressed={eyes === 'text'}
            onClick={() => onEyesChange('text')}
          >
            <IconEye size={12} />
            Agent&apos;s eyes
          </button>
        </div>
      </header>

      <div className="viewport">
        <div className="viewport__frame">
          {!view && (
            <div className="viewport__empty">
              <p className="viewport__empty-title">No browser session yet</p>
              <p className="viewport__empty-body">
                Start a run from the chat panel to watch the live browser screen and inspect what
                the agent reads.
              </p>
            </div>
          )}

          {view && eyes === 'text' && (
            snapshot ? (
              <div className="eyes">
                <SnapshotText text={snapshot} taints={taints} />
              </div>
            ) : (
              <div className="viewport__empty">
                <p className="viewport__empty-title">No snapshot text yet</p>
                <p className="viewport__empty-body">
                  Once the agent reads a page, the exact text snapshot appears here with flagged
                  lines highlighted.
                </p>
              </div>
            )
          )}

          {view && eyes === 'page' && (
            src ? (
              <img
                className="viewport__img"
                src={src}
                alt={`Browser showing ${url || 'the current page'}`}
                draggable={false}
              />
            ) : (
              <div className="viewport__empty">
                <p className="viewport__empty-title">
                  {view.status === 'running'
                    ? 'Waiting for first frame…'
                    : model.errors[0]?.title ?? 'No screenshot recorded'}
                </p>
                <p className="viewport__empty-body">
                  {view.status === 'running'
                    ? 'Frames stream live as soon as Chromium paints the page.'
                    : model.errors[0]?.detail || 'Select a step with a screenshot or switch to Agent’s eyes.'}
                </p>
              </div>
            )
          )}
        </div>
      </div>

      {timeline}
    </section>
  );
}
