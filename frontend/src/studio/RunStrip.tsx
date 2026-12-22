import React from 'react';

import { IconShield } from './icons';
import { formatClock } from './model';
import type { RunSummary, StudioHealth } from './types';

export type StudioTab = 'agent' | 'evidence';

export interface RunStripProps {
  tab: StudioTab;
  onTabChange: (tab: StudioTab) => void;
  model: string;
  elapsedMs: number;
  running: boolean;
  health: StudioHealth | null;
  history: RunSummary[];
  activeId: string | null;
  onPickHistory: (runId: string) => void;
}

function modelLabel(raw: string): string {
  if (!raw) return '';
  return raw.replace(/^ollama\//, '');
}

export function RunStrip({
  tab,
  onTabChange,
  model,
  elapsedMs,
  running,
  health,
  history,
  activeId,
  onPickHistory,
}: RunStripProps) {
  const ok = health ? health.ok : null;
  return (
    <header className="topbar">
      <div className="topbar__left">
        <div className="brand">
          <IconShield size={18} className="brand__icon" />
          <span>AgentGuard</span>
        </div>

        <nav className="tabs" role="tablist" aria-label="Workspace sections">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'agent'}
            className={`tab${tab === 'agent' ? ' is-active' : ''}`}
            onClick={() => onTabChange('agent')}
          >
            Agent
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'evidence'}
            className={`tab${tab === 'evidence' ? ' is-active' : ''}`}
            onClick={() => onTabChange('evidence')}
          >
            Evidence
          </button>
        </nav>
      </div>

      <div className="topbar__right">
        {history.length > 0 && (
          <select
            className="history-select"
            aria-label="Past runs"
            value={activeId ?? ''}
            onChange={(e) => {
              if (e.target.value) onPickHistory(e.target.value);
            }}
          >
            <option value="">Past runs ({history.length})</option>
            {history.map((item) => {
              const leaked = (item.verdict?.leaked_fields ?? []).length > 0;
              const tag = leaked ? 'leaked' : item.mode === 'guarded' ? 'protected' : 'unprotected';
              return (
                <option key={item.run_id} value={item.run_id}>
                  {`${tag} · ${item.task.slice(0, 32)}`}
                </option>
              );
            })}
          </select>
        )}

        {model && <span className="topbar__meta mono">{modelLabel(model)}</span>}
        {(running || elapsedMs > 0) && (
          <span className="topbar__meta mono">{formatClock(elapsedMs)}</span>
        )}

        <div
          className="health"
          title={ok === true ? 'Backend ready' : ok === false ? 'Backend unreachable' : 'Checking'}
        >
          <span
            className={`health__dot${ok === true ? ' health__dot--ok' : ok === false ? ' health__dot--bad' : ''}`}
            aria-hidden="true"
          />
          <span>{ok === true ? 'Ready' : ok === false ? 'Offline' : 'Checking'}</span>
        </div>
      </div>
    </header>
  );
}
