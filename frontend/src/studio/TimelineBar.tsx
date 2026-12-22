import React, { useEffect, useRef } from 'react';

import { IconRotate } from './icons';
import type { Stamp } from './model';
import type { RunModel, RunView, Step } from './types';

export interface TimelineBarProps {
  view: RunView | null;
  model: RunModel;
  selectedIndex: number;
  live: boolean;
  onSelect: (index: number) => void;
  onLive: () => void;
  onReplay: () => void;
  replaying: boolean;
  stamp: Stamp | null;
  running: boolean;
}

function sentenceCase(text: string): string {
  if (!text) return text;
  return text.charAt(0).toUpperCase() + text.slice(1).toLowerCase();
}

function chipClass(step: Step, selected: boolean): string {
  const classes = ['tchip'];
  if (step.resultState === 'blocked') classes.push('is-blocked');
  else if (step.leaks.length > 0) classes.push('is-leak');
  else if (step.confirmation) classes.push('is-confirm');
  if (selected) classes.push('is-selected');
  return classes.join(' ');
}

export function TimelineBar({
  view,
  model,
  selectedIndex,
  live,
  onSelect,
  onLive,
  onReplay,
  replaying,
  stamp,
  running,
}: TimelineBarProps) {
  const selectedRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    const node = selectedRef.current;
    if (node && typeof node.scrollIntoView === 'function') {
      node.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'center' });
    }
  }, [selectedIndex, model.steps.length]);

  if (!view) {
    return (
      <footer className="timeline">
        <span className="topbar__meta">Step timeline appears here once a run starts.</span>
        <span className="badge badge--muted">Ready</span>
      </footer>
    );
  }

  return (
    <footer className="timeline" aria-label="Step timeline">
      <div className="timeline__left">
        <button
          type="button"
          className={`btn btn--sm${live ? ' btn--primary' : ''}`}
          onClick={onLive}
        >
          {running ? 'Live' : 'Latest'}
        </button>
        {model.steps.length > 0 && (
          <button
            type="button"
            className="btn btn--sm"
            onClick={onReplay}
            aria-pressed={replaying}
            title="Replay steps (R)"
          >
            <IconRotate size={12} />
            Replay
          </button>
        )}

        <div className="timeline__chips">
          {model.steps.map((step, idx) => {
            const selected = idx === selectedIndex;
            return (
              <button
                key={step.index}
                ref={selected ? selectedRef : undefined}
                type="button"
                className={chipClass(step, selected)}
                onClick={() => onSelect(idx)}
                aria-label={`Step ${step.index}: ${step.title}`}
                aria-current={selected ? 'step' : undefined}
              >
                <span className="mono">{step.index}</span>
                <span>{step.shortLabel}</span>
              </button>
            );
          })}
        </div>
      </div>

      <div className="timeline__verdict">
        {stamp ? (
          <span className={`badge badge--${stamp.tone === 'muted' ? 'muted' : stamp.tone}`}>
            {sentenceCase(stamp.headline)}
          </span>
        ) : running ? (
          <span className="badge badge--green">Running</span>
        ) : null}
      </div>
    </footer>
  );
}
