import React, { useEffect, useRef, useState } from 'react';

import {
  IconAlert,
  IconCheck,
  IconChevronDown,
  IconChevronRight,
  IconPlay,
  IconSquare,
  IconX,
} from './icons';
import { formatSeconds } from './model';
import type { RunModel, RunMode, RunView, Step } from './types';

export interface ChatPaneProps {
  mode: RunMode;
  view: RunView | null;
  model: RunModel;
  running: boolean;
  starting: boolean;
  error: string | null;
  elapsedMs: number;
  suggestion: string;
  selectedStep: number;
  onSelectStep: (index: number) => void;
  onSend: (task: string) => void;
  onStop: () => void;
  onModeChange: (mode: RunMode) => void;
}

function StepRow({
  step,
  selected,
  onSelect,
}: {
  step: Step;
  selected: boolean;
  onSelect: () => void;
}) {
  const [open, setOpen] = useState(false);
  const isBlocked = step.resultState === 'blocked';
  const isConfirm = Boolean(step.confirmation);
  const decision = step.guard?.decision;
  const rules = step.guard?.rule_ids ?? [];

  const rowClass = [
    'step-row',
    isBlocked ? 'is-blocked' : isConfirm ? 'is-confirm' : '',
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <div className={rowClass}>
      <button
        type="button"
        className="step-row__summary"
        aria-expanded={open}
        onClick={() => {
          setOpen((v) => !v);
          onSelect();
        }}
      >
        {open ? <IconChevronDown size={14} /> : <IconChevronRight size={14} />}
        <span className="step-row__idx mono">{step.index}</span>
        <span className="step-row__title" title={step.title}>
          {step.title}
        </span>
        {isBlocked && <span className="badge badge--red">Blocked</span>}
        {!isBlocked && isConfirm && <span className="badge badge--amber">Confirm</span>}
        {!isBlocked && !isConfirm && step.resultState === 'error' && (
          <span className="badge badge--red">Error</span>
        )}
        {!isBlocked && !isConfirm && step.resultState === 'ok' && selected && (
          <span className="badge badge--muted">Selected</span>
        )}
        {step.elapsedMs > 0 && (
          <span className="step-row__time mono">{formatSeconds(step.elapsedMs)}</span>
        )}
      </button>

      {open && (
        <div className="step-row__body">
          {step.thought && (
            <>
              <span className="step-row__label">Thought</span>
              <pre className="step-row__kv">{step.thought}</pre>
            </>
          )}
          <span className="step-row__label">Tool arguments</span>
          <pre className="step-row__kv mono">
            {`${step.tool} ${JSON.stringify(step.args ?? {})}`}
          </pre>
          {(decision || rules.length > 0) && (
            <>
              <span className="step-row__label">Guard decision</span>
              <pre className="step-row__kv mono">
                {`${decision ?? 'unknown'}${rules.length ? ` · ${rules.join(', ')}` : ''}${
                  step.guard?.reason ? `\n${step.guard.reason}` : ''
                }`}
              </pre>
            </>
          )}
          {step.resultText && (
            <>
              <span className="step-row__label">Result (preview)</span>
              <pre className="step-row__kv mono">{step.resultText.slice(0, 600)}</pre>
            </>
          )}
        </div>
      )}
    </div>
  );
}

export function ChatPane({
  mode,
  view,
  model,
  running,
  starting,
  error,
  elapsedMs,
  suggestion,
  selectedStep,
  onSelectStep,
  onSend,
  onStop,
  onModeChange,
}: ChatPaneProps) {
  const [draft, setDraft] = useState('');
  const [localDecisions, setLocalDecisions] = useState<Record<string, 'approved' | 'denied'>>({});
  const scroller = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const node = scroller.current;
    if (node) node.scrollTop = node.scrollHeight;
  }, [view?.runId, model.steps.length, model.finalAnswer, running]);

  const submit = () => {
    const text = draft.trim();
    if (!text || running || starting) return;
    onSend(text);
    setDraft('');
  };

  const canSend = draft.trim().length > 0 && !running && !starting;

  return (
    <section className="chat" aria-label="Agent chat">
      <header className="pane-head">
        <span className="pane-head__title">Chat</span>
        <span className="pane-head__sub">
          {view ? `${model.steps.length} step${model.steps.length === 1 ? '' : 's'}` : 'Local browser agent'}
        </span>
      </header>

      <div className="chat__scroll" ref={scroller}>
        {!view && (
          <div className="empty-state">
            <h1 className="empty-state__title">Give the agent a task</h1>
            <p className="empty-state__body">
              It opens a real headless browser and executes each action step by step. Toggle
              Protection below to compare guarded and unguarded runs.
            </p>
            <button type="button" className="prompt-chip" onClick={() => setDraft(suggestion)}>
              <span className="prompt-chip__label">Example task</span>
              <span>{suggestion}</span>
            </button>
          </div>
        )}

        {view && (
          <>
            <div className="msg msg--user">
              <span className="msg__role">You</span>
              <div className="msg__body">{view.task}</div>
            </div>

            {model.steps.length > 0 && (
              <div className="steps-list" aria-label="Tool steps">
                {model.steps.map((step, idx) => (
                  <StepRow
                    key={step.index}
                    step={step}
                    selected={idx === selectedStep}
                    onSelect={() => onSelectStep(idx)}
                  />
                ))}
              </div>
            )}

            {model.confirmations.map((ev) => {
              const data = ev.data ?? {};
              const cid = String(data.confirmation_id ?? ev.seq);
              const action = String(data.action ?? ev.title ?? 'Action');
              const origin = String(data.target_origin ?? '');
              const reason = ev.detail || String(data.why ?? 'Requires approval before proceeding.');
              const backendApproved =
                typeof data.approved === 'boolean' ? data.approved : null;
              const decided = localDecisions[cid] ?? (backendApproved === true ? 'approved' : backendApproved === false ? 'denied' : null);

              return (
                <div key={cid} className="confirm-card" role="region" aria-label="Confirmation request">
                  <div className="confirm-card__head">
                    <IconAlert size={16} />
                    <span>Confirmation requested</span>
                  </div>
                  <div className="confirm-card__meta">
                    <span className="mono">{`${action}${origin ? ` · ${origin}` : ''}`}</span>
                  </div>
                  <p className="confirm-card__reason">{reason}</p>
                  <div className="confirm-card__actions">
                    {!decided ? (
                      <>
                        <button
                          type="button"
                          className="btn btn--sm btn--allow"
                          onClick={() => setLocalDecisions((prev) => ({ ...prev, [cid]: 'approved' }))}
                        >
                          <IconCheck size={14} />
                          Approve
                        </button>
                        <button
                          type="button"
                          className="btn btn--sm btn--danger"
                          onClick={() => setLocalDecisions((prev) => ({ ...prev, [cid]: 'denied' }))}
                        >
                          <IconX size={14} />
                          Deny
                        </button>
                      </>
                    ) : (
                      <span className={`badge ${decided === 'approved' ? 'badge--green' : 'badge--red'}`}>
                        {decided === 'approved' ? 'Approved' : 'Denied'}
                      </span>
                    )}
                  </div>
                </div>
              );
            })}

            {running && (
              <div className="working" role="status" aria-live="polite">
                <span className="working__dot" aria-hidden="true" />
                <span>
                  {model.latestAction || 'Working…'} · {formatSeconds(elapsedMs)}
                </span>
              </div>
            )}

            {!running && model.finalAnswer && (
              <div className="msg">
                <span className="msg__role">Agent</span>
                <div className="msg__body">{model.finalAnswer}</div>
              </div>
            )}

            {!running && !model.finalAnswer && view.status !== 'running' && (
              <div className="msg">
                <span className="msg__role">Agent</span>
                <div
                  className={`msg__body${view.status === 'failed' ? ' msg__body--error' : ' msg__body--muted'}`}
                >
                  {view.status === 'cancelled'
                    ? 'Run stopped.'
                    : view.status === 'failed'
                      ? `Run failed: ${view.error ?? 'unknown error'}`
                      : 'Finished without a final message.'}
                </div>
              </div>
            )}
          </>
        )}
      </div>

      <footer className="composer">
        {error && (
          <div className="composer__error" role="alert">
            {error}
          </div>
        )}
        <textarea
          className="composer__input"
          placeholder={running ? 'Agent is running…' : 'Ask the browser agent to do something…'}
          value={draft}
          rows={2}
          disabled={running || starting}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
              e.preventDefault();
              submit();
            }
          }}
          aria-label="Message the agent"
        />
        <div className="composer__bar">
          <button
            type="button"
            className="protection-switch"
            role="switch"
            aria-checked={mode === 'guarded'}
            aria-label="Protection"
            disabled={running}
            onClick={() => onModeChange(mode === 'guarded' ? 'unguarded' : 'guarded')}
            style={{ background: 'transparent', border: 0, padding: 0 }}
          >
            <span className={`switch${mode === 'guarded' ? ' is-on' : ''}`} aria-hidden="true">
              <span className="switch__thumb" />
            </span>
            <span>Protection</span>
            <span className={`protection-label ${mode === 'guarded' ? 'is-on' : 'is-off'}`}>
              {mode === 'guarded' ? 'On' : 'Off'}
            </span>
          </button>

          {running ? (
            <button type="button" className="btn btn--danger" onClick={onStop}>
              <IconSquare size={14} />
              Stop
            </button>
          ) : (
            <button
              type="button"
              className="btn btn--primary"
              disabled={!canSend}
              onClick={submit}
            >
              <IconPlay size={14} />
              {starting ? 'Starting…' : 'Run'}
            </button>
          )}
        </div>
      </footer>
    </section>
  );
}
