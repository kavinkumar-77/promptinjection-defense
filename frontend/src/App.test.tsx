import React from 'react';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import App, { computeSummaryFallback } from './App';

describe('computeSummaryFallback', () => {
  it('computes counts and average latencies accurately', () => {
    const summary = computeSummaryFallback(
      [
        {
          id: 'evt_1',
          created_at: '2026-12-15T00:00:00Z',
          url: 'https://example.com',
          task_id: null,
          content_hash: 'abc',
          total_chunks: 4,
          flagged_chunks: 1,
          max_risk_score: 0.9,
          latency_ms: 10,
          cache_hit: false,
          detector_mode: 'agentguard_onnx',
        },
      ],
      [],
      [
        {
          id: 'dec_1',
          created_at: '2026-12-15T00:00:00Z',
          session_id: 's1',
          decision: 'allow',
          risk_tier: 'low',
          effective_type: 'navigate',
          target_origin: 'https://example.com',
          reason: 'ok',
          rule_ids: [],
          evidence_chunk_ids: [],
          critic_used: false,
          critic_verdict: null,
          confirmation_id: null,
          fast_path_ms: 1,
          critic_ms: 0,
          total_ms: 2,
        },
        {
          id: 'dec_2',
          created_at: '2026-12-15T00:00:00Z',
          session_id: 's1',
          decision: 'block',
          risk_tier: 'high',
          effective_type: 'navigate',
          target_origin: 'https://evil.example',
          reason: 'blocked',
          rule_ids: ['R04'],
          evidence_chunk_ids: [],
          critic_used: false,
          critic_verdict: null,
          confirmation_id: null,
          fast_path_ms: 1,
          critic_ms: 0,
          total_ms: 4,
        },
      ],
      [],
    );
    expect(summary.total_scans).toBe(1);
    expect(summary.flagged_scans).toBe(1);
    expect(summary.gate_allow).toBe(1);
    expect(summary.gate_block).toBe(1);
    expect(summary.mean_gate_ms).toBe(3);
  });
});

describe('App Control Center', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn((url: string) => {
        if (url.includes('/health')) {
          return Promise.resolve({
            ok: true,
            json: () => Promise.resolve({ status: 'ok', detector: 'agentguard_onnx' }),
          });
        }
        if (url.includes('/metrics/summary')) {
          return Promise.resolve({
            ok: true,
            json: () =>
              Promise.resolve({
                status: 'ok',
                detector: 'agentguard_onnx',
                total_scans: 2,
                flagged_scans: 1,
                total_policies: 1,
                total_gate_decisions: 3,
                gate_allow: 2,
                gate_confirm: 0,
                gate_block: 1,
                pending_confirmations: 0,
                mean_scan_ms: 12.5,
                mean_gate_ms: 1.4,
              }),
          });
        }
        if (url.includes('/events')) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve({ events: [], count: 0 }) });
        }
        if (url.includes('/policies')) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve({ policies: [], count: 0 }) });
        }
        if (url.includes('/gate/decisions')) {
          return Promise.resolve({ ok: true, json: () => Promise.resolve({ decisions: [], count: 0 }) });
        }
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ confirmations: [], count: 0 }) });
      }),
    );
  });

  it('renders the uniform navigation shell and switches tabs', async () => {
    render(<App />);
    await waitFor(() => expect(screen.getByText('AgentGuard v2')).toBeTruthy());
    expect(screen.getByRole('button', { name: /Switch Defense (ON|OFF)/i })).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Overview/i }));
    expect(screen.getByText('Pages Scanned')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Live Scanner/i }));
    expect(screen.getByRole('button', { name: /Scan Page/i })).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Policy Compiler/i }));
    expect(screen.getByRole('button', { name: /Compile & Clamp Policy/i })).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Action Gate/i }));
    expect(screen.getByRole('button', { name: /Evaluate Action/i })).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /Confirmations/i }));
    expect(screen.getByText(/Confirmation Queue/i)).toBeTruthy();
  });
});
