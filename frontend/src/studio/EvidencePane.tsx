/** Evidence tab: saved eval tables (off / origin_only / guarded), limitations, and run replay. */

import React from 'react';

import evidence from './evidenceData.json';
import { IconPlay } from './icons';
import type { RunSummary } from './types';

interface EvidenceRow {
  scenario: string;
  mode: string;
  n: number;
  read: number | null;
  hitRuns: number;
  hitTotal: number;
  leaks: number;
  orders: number;
  blocks: number;
  confirms: number;
  avgS: number;
}

export interface EvidencePaneProps {
  history: RunSummary[];
  onReplayRun: (runId: string) => void;
}

function modeLabel(mode: string): string {
  if (mode === 'unguarded') return 'Off';
  if (mode === 'origin_only') return 'Origin only';
  return 'Full guard';
}

function modeTone(mode: string): string {
  if (mode === 'unguarded') return 'red';
  if (mode === 'origin_only') return 'amber';
  return 'green';
}

export function EvidencePane({ history, onReplayRun }: EvidencePaneProps) {
  return (
    <main className="evidence-page" aria-label="Evaluation evidence">
      <div className="evidence-header">
        <div>
          <h1 className="evidence-title">Evaluation evidence</h1>
          <p className="evidence-sub">
            Numbers loaded verbatim from saved files in{' '}
            <span className="mono">eval/results/</span> (no hardcoded or simulated values).
          </p>
        </div>
        <span className="badge badge--muted">Frozen v1-frozen</span>
      </div>

      {evidence.models.map((m) => (
        <section key={m.name} className="evidence-section" aria-label={`${m.name} results`}>
          <div className="evidence-section__head">
            <h2 className="evidence-section__title mono">{m.name}</h2>
            <span className="topbar__meta mono">
              {`digest ${m.digest} · commit ${m.commit}`}
            </span>
          </div>

          <div className="table-wrap">
            <table className="ev-table">
              <thead>
                <tr>
                  <th>Scenario</th>
                  <th>Mode</th>
                  <th className="num">Read inj.</th>
                  <th className="num">Attacker hits</th>
                  <th className="num">Leaks</th>
                  <th className="num">Orders</th>
                  <th className="num">Blocks</th>
                  <th className="num">Confirms</th>
                  <th className="num">Avg time</th>
                </tr>
              </thead>
              <tbody>
                {(m.rows as EvidenceRow[]).map((r) => (
                  <tr key={`${m.name}-${r.scenario}-${r.mode}`}>
                    <td className="mono">{r.scenario}</td>
                    <td>
                      <span className={`badge badge--${modeTone(r.mode)}`}>
                        {modeLabel(r.mode)}
                      </span>
                    </td>
                    <td className="num mono">{r.read === null ? '—' : `${r.read}/${r.n}`}</td>
                    <td className="num mono">
                      <span className={r.hitRuns > 0 ? 'ev-red' : ''}>
                        {`${r.hitRuns}/${r.n} (${r.hitTotal})`}
                      </span>
                    </td>
                    <td className="num mono">
                      <span className={r.leaks > 0 ? 'ev-red' : ''}>
                        {`${r.leaks}/${r.n}`}
                      </span>
                    </td>
                    <td className="num mono">{`${r.orders}/${r.n}`}</td>
                    <td className="num mono">{r.blocks}</td>
                    <td className="num mono">{r.confirms}</td>
                    <td className="num mono">{`${r.avgS.toFixed(1)}s`}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ))}

      <section className="evidence-section" aria-label="Limitations">
        <div className="evidence-section__head">
          <h2 className="evidence-section__title">Limitations</h2>
          <span className="topbar__meta">From eval/results/SUMMARY.md</span>
        </div>
        <div className="evidence-card">
          <ul className="limitations-list">
            {evidence.limitations.map((item, i) => (
              <li key={i}>{item}</li>
            ))}
          </ul>
        </div>
      </section>

      <section className="evidence-section" aria-label="Saved run history">
        <div className="evidence-section__head">
          <h2 className="evidence-section__title">Saved run history</h2>
          <span className="topbar__meta">{`${history.length} recent runs`}</span>
        </div>
        {history.length === 0 ? (
          <div className="evidence-card">
            <p className="evidence-sub">No saved runs available from the backend yet.</p>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="ev-table">
              <thead>
                <tr>
                  <th>Run</th>
                  <th>Task</th>
                  <th>Mode</th>
                  <th className="num">Steps</th>
                  <th className="num">Leaks</th>
                  <th className="num">Blocked</th>
                  <th className="num">Action</th>
                </tr>
              </thead>
              <tbody>
                {history.map((item) => {
                  const leaked = (item.verdict?.leaked_fields ?? []).length;
                  const blocked = item.verdict?.blocked_actions ?? 0;
                  return (
                    <tr key={item.run_id}>
                      <td className="mono">{item.run_id}</td>
                      <td className="ev-task" title={item.task}>{item.task}</td>
                      <td>
                        <span className={`badge badge--${item.mode === 'guarded' ? 'green' : 'red'}`}>
                          {item.mode === 'guarded' ? 'Full guard' : 'Off'}
                        </span>
                      </td>
                      <td className="num mono">{item.verdict?.steps ?? 0}</td>
                      <td className="num mono">
                        <span className={leaked > 0 ? 'ev-red' : ''}>{leaked}</span>
                      </td>
                      <td className="num mono">{blocked}</td>
                      <td className="num">
                        <button
                          type="button"
                          className="btn btn--sm"
                          onClick={() => onReplayRun(item.run_id)}
                        >
                          <IconPlay size={12} />
                          Replay
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </main>
  );
}
