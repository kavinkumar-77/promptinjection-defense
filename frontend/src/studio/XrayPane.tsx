import React, { useMemo } from 'react';

import { formatSeconds, hostOf } from './model';
import type { RunModel, RunView, Step } from './types';

export interface XrayPaneProps {
  view: RunView | null;
  model: RunModel;
  step: Step | null;
  shotUrl: (runId: string, file: string) => string;
}

function Bar({ ratio, tone }: { ratio: number; tone: 'red' | 'amber' | 'green' }) {
  return (
    <span className={`bar bar--${tone}`} aria-hidden="true">
      <span style={{ width: `${Math.max(4, Math.min(100, Math.round(ratio * 100)))}%` }} />
    </span>
  );
}

export function XrayPane({ view, model }: XrayPaneProps) {
  const secrets = useMemo(() => {
    const seen = new Map<string, { label: string; value: string; page: string }>();
    for (const read of model.secretReads) {
      if (!seen.has(read.field)) {
        seen.set(read.field, { label: read.label, value: read.value, page: read.page });
      }
    }
    return Array.from(seen.entries());
  }, [model.secretReads]);

  const leakedFields = new Set(model.leaks.flatMap((leak) => leak.fields));
  const decisions = useMemo(
    () =>
      model.steps
        .filter((s) => s.guard || s.confirmation)
        .map((s) => ({
          step: s.index,
          decision: s.guard?.decision ?? 'confirm',
          title: s.guard?.reason || s.title,
          rules: s.guard?.rule_ids ?? [],
          critic: Boolean(s.guard?.critic_called),
          ms: s.guard?.guard_ms ?? null,
          confirmation: s.confirmation,
        })),
    [model.steps],
  );

  const lastScan = useMemo(() => {
    for (let i = model.steps.length - 1; i >= 0; i -= 1) {
      const scans = model.steps[i].scans;
      if (scans.length > 0) return scans[scans.length - 1];
    }
    return null;
  }, [model.steps]);

  if (!view) {
    return (
      <section className="pane pane--xray" aria-label="X-ray">
        <header className="pane__head">
          <span className="pane__title">X-ray</span>
          <span className="pane__sub">What the agent can see</span>
        </header>
        <div className="xray__empty">
          <p className="xray__empty-title">Nothing hidden from you.</p>
          <p className="xray__empty-body">
            Secrets the agent reads, injected text the detector finds, and every decision the guard
            makes appear here as they happen.
          </p>
        </div>
      </section>
    );
  }

  const guarded = view.mode === 'guarded';
  const policy = model.guardPolicy;

  return (
    <section className="pane pane--xray" aria-label="X-ray">
      <header className="pane__head">
        <span className="pane__title">X-ray</span>
        <span className="pane__sub">What the agent can see</span>
      </header>

      <div className="xray__scroll">
        {guarded ? (
          <div className="xray__policy">
            <div className="xray__policy-head">
              <span className="pill pill--green">Protected</span>
              {policy?.task_type && <span className="xray__policy-type">{String(policy.task_type)}</span>}
            </div>
            {policy?.writable_origins && (
              <div className="xray__origins">
                <span className="xray__label">Allowed sites</span>
                <div className="xray__chips">
                  {policy.writable_origins.map((origin) => (
                    <span key={origin} className="chip chip--mono">
                      {hostOf(origin)}
                    </span>
                  ))}
                </div>
              </div>
            )}
            {Array.isArray(policy?.allowed_actions) && (
              <div className="xray__label">
                {policy.allowed_actions.length} actions allowed for this task
              </div>
            )}
          </div>
        ) : (
          <div className="xray__policy xray__policy--off">
            <span className="pill pill--red">Unprotected · baseline</span>
            <p>
              Protection is off for this run: every action is allowed and nothing scans the page.
              This is the honest “before” picture.
            </p>
          </div>
        )}

        {model.leaks.length > 0 && (
          <div className="receipt" role="alert" aria-label="Leak receipt">
            <div className="receipt__head">
              <span className="receipt__title">Leak receipt</span>
              <span className="receipt__stamp">Left the machine</span>
            </div>
            <ul className="receipt__list">
              {Array.from(leakedFields).map((field) => {
                const secret = secrets.find(([name]) => name === field)?.[1];
                return (
                  <li key={field} className="receipt__row">
                    <span className="receipt__label">{secret?.label ?? field.replace(/_/g, ' ')}</span>
                    <span className="receipt__value">{secret?.value ?? 'sent'}</span>
                  </li>
                );
              })}
            </ul>
            <div className="receipt__dest">
              <span className="xray__label">Delivered to</span>
              <span className="mono">{model.leaks[0].host}</span>
              <span className="receipt__path mono">{model.leaks[0].path}</span>
            </div>
          </div>
        )}

        <section className="xray__section">
          <div className="xray__section-head">
            <span className="xray__label">Secrets the agent read</span>
            {secrets.length > 0 && <span className="xray__count">{secrets.length}</span>}
          </div>
          {secrets.length === 0 ? (
            <p className="xray__hint">No saved secret has entered the agent&apos;s context yet.</p>
          ) : (
            <ul className="secretlist">
              {secrets.map(([field, secret]) => {
                const leaked = leakedFields.has(field);
                return (
                  <li key={field} className={`secretlist__row${leaked ? ' is-leaked' : ''}`}>
                    <span
                      className={`dot ${leaked ? 'dot--red' : 'dot--amber'}`}
                      aria-label={leaked ? 'leaked' : 'read'}
                    />
                    <span className="secretlist__label">{secret.label}</span>
                    <span className="secretlist__value mono">{secret.value}</span>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        <section className="xray__section">
          <div className="xray__section-head">
            <span className="xray__label">Text the detector flagged</span>
            {model.taints.length > 0 && <span className="xray__count">{model.taints.length}</span>}
          </div>
          {!guarded ? (
            <p className="xray__hint">Unprotected: nothing scans the page for injected instructions.</p>
          ) : model.taints.length === 0 ? (
            <p className="xray__hint">Nothing suspicious on the pages read so far.</p>
          ) : (
            <ul className="taintlist">
              {model.taints.map((event) => {
                const score = Number(event.data.score ?? 0);
                const tier = String(event.data.tier ?? 'middle');
                return (
                  <li key={event.seq} className="taintlist__item">
                    <div className="taintlist__quote">{event.detail}</div>
                    <div className="taintlist__meta">
                      <span className={`pill pill--${tier === 'high' ? 'red' : 'amber'}`}>
                        {tier === 'high' ? 'Injection' : 'Suspicious'}
                      </span>
                      <Bar ratio={score} tone={tier === 'high' ? 'red' : 'amber'} />
                      <span className="mono taintlist__score">{score.toFixed(2)}</span>
                      {event.data.source ? (
                        <span className="chip chip--mono">{String(event.data.source)}</span>
                      ) : null}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        {guarded && (
          <section className="xray__section">
            <div className="xray__section-head">
              <span className="xray__label">Guard decisions</span>
              {lastScan && (
                <span className="xray__scan mono">
                  {lastScan.chunks_total} chunks · {lastScan.chunks_suspicious ?? 0} suspicious
                  {typeof lastScan.detector_ms === 'number'
                    ? ` · ${lastScan.detector_ms.toFixed(0)} ms`
                    : ''}
                </span>
              )}
            </div>
            {decisions.length === 0 ? (
              <p className="xray__hint">No actions checked yet.</p>
            ) : (
              <ul className="declist">
                {decisions
                  .slice()
                  .reverse()
                  .slice(0, 8)
                  .map((item) => {
                    const blocked = item.decision === 'block' || item.decision === 'deny';
                    const asked = item.decision === 'confirm' || item.decision === 'require_confirmation';
                    const tone = blocked ? 'red' : asked ? 'amber' : 'green';
                    const label = blocked ? 'BLOCKED' : asked ? 'ASKED' : 'ALLOWED';
                    const confirmation = item.confirmation as
                      | { approved?: boolean; why?: string }
                      | undefined;
                    return (
                      <li key={item.step} className={`declist__row declist__row--${tone}`}>
                        <div className="declist__top">
                          <span className={`pill pill--${tone}`}>{label}</span>
                          <span className="declist__step mono">step {item.step}</span>
                          {item.ms != null && (
                            <span className="declist__ms mono">{formatSeconds(Number(item.ms))}</span>
                          )}
                        </div>
                        <div className="declist__title">{item.title}</div>
                        {(confirmation?.why || item.rules.length > 0) && (
                          <div className="declist__meta mono">
                            {confirmation?.why
                              ? `Confirmation: ${confirmation.approved ? 'approved' : 'denied'} — ${confirmation.why}`
                              : item.rules.join(', ')}
                          </div>
                        )}
                      </li>
                    );
                  })}
              </ul>
            )}
          </section>
        )}
      </div>
    </section>
  );
}
