import React from 'react';

export function Badge({
  tone = 'neutral',
  children,
}: {
  tone?: 'allow' | 'confirm' | 'block' | 'info' | 'neutral';
  children: React.ReactNode;
}) {
  return <span className={`badge ${tone}`}>{children}</span>;
}

export function decisionTone(value?: string | null): 'allow' | 'confirm' | 'block' | 'neutral' {
  const v = (value || '').toLowerCase();
  if (v === 'allow' || v === 'approved' || v === 'ok') return 'allow';
  if (v === 'confirm' || v === 'require_confirmation' || v === 'pending' || v === 'uncertain') return 'confirm';
  if (v === 'block' || v === 'denied' || v === 'timed_out' || v === 'high') return 'block';
  return 'neutral';
}

export function MetricTile({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: string | number;
  hint?: string;
  tone?: 'allow' | 'confirm' | 'block';
}) {
  const color =
    tone === 'allow' ? 'var(--allow)' : tone === 'confirm' ? 'var(--confirm)' : tone === 'block' ? 'var(--block)' : 'var(--text-primary)';
  return (
    <div className="metric-tile">
      <div className="metric-label">{label}</div>
      <div className="metric-value" style={{ color }}>{value}</div>
      {hint && <div className="metric-hint">{hint}</div>}
    </div>
  );
}

export function Card({
  title,
  actions,
  children,
}: {
  title: string;
  actions?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <section className="card">
      <div className="card-header">
        <h2 className="card-title">{title}</h2>
        {actions}
      </div>
      <div className="card-body">{children}</div>
    </section>
  );
}

export function fmtTime(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleTimeString();
}
