/** AgentGuard Studio — two-tab developer tool: Agent (live) and Evidence (eval + history). */

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';

import {
  cancelRun,
  listRuns,
  shotUrl,
  startChat,
  studioHealth,
  subscribeRun,
  SUGGESTED_PROMPT,
} from './api';
import { BrowserPane } from './BrowserPane';
import { ChatPane } from './ChatPane';
import { applyEvent, buildRunModel, runFromSnapshot, verdictStamp } from './model';
import { RunStrip, type StudioTab } from './RunStrip';
import { TimelineBar } from './TimelineBar';
import type { RunMode, RunSummary, RunView, StudioHealth } from './types';

export interface StudioAppProps {
  /** Test hook: skip network health/history fetches. */
  disableBoot?: boolean;
}

export default function StudioApp({ disableBoot = false }: StudioAppProps) {
  const [tab, setTab] = useState<StudioTab>('agent');
  const [health, setHealth] = useState<StudioHealth | null>(null);
  const [views, setViews] = useState<Record<string, RunView>>({});
  const [history, setHistory] = useState<RunSummary[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [nextMode, setNextMode] = useState<RunMode>('guarded');
  const [selectedStep, setSelectedStep] = useState<number | null>(null);
  const [eyes, setEyes] = useState<'page' | 'text'>('page');
  const [replaying, setReplaying] = useState(false);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const subs = useRef<Record<string, () => void>>({});

  const refreshHealth = useCallback(async () => {
    try {
      setHealth(await studioHealth());
    } catch {
      setHealth({ ok: false });
    }
  }, []);

  const refreshHistory = useCallback(async () => {
    try {
      setHistory(await listRuns());
    } catch {
      /* offline or empty */
    }
  }, []);

  useEffect(() => {
    if (disableBoot) return;
    void refreshHealth();
    void refreshHistory();
    const timer = window.setInterval(() => void refreshHealth(), 20000);
    return () => window.clearInterval(timer);
  }, [disableBoot, refreshHealth, refreshHistory]);

  useEffect(
    () => () => {
      Object.values(subs.current).forEach((close) => close());
      subs.current = {};
    },
    [],
  );

  const active = activeId ? views[activeId] ?? null : null;
  const activeRunning = Boolean(active && active.status === 'running');

  useEffect(() => {
    if (!activeRunning) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 500);
    return () => window.clearInterval(timer);
  }, [activeRunning]);

  const watch = useCallback(
    (runId: string) => {
      subs.current[runId]?.();
      subs.current[runId] = subscribeRun(runId, {
        onEvent: (event) => {
          setViews((prev) => {
            const current = prev[runId];
            if (!current) return prev;
            return { ...prev, [runId]: applyEvent(current, event) };
          });
        },
        onClose: () => {
          void refreshHistory();
        },
      });
    },
    [refreshHistory],
  );

  const startRun = useCallback(
    async (task: string, mode: RunMode) => {
      setError(null);
      setStarting(true);
      try {
        const summary = await startChat({ message: task.trim(), mode });
        const view: RunView = {
          runId: summary.run_id,
          task: summary.task,
          mode: summary.mode === 'guarded' ? 'guarded' : 'unguarded',
          model: summary.model,
          status: 'running',
          startedAt: summary.started_at,
          finishedAt: null,
          events: [],
          frame: null,
          verdict: null,
          error: null,
        };
        setViews((prev) => ({ ...prev, [summary.run_id]: view }));
        setActiveId(summary.run_id);
        setSelectedStep(null);
        setReplaying(false);
        setTab('agent');
        watch(summary.run_id);
        void refreshHistory();
      } catch (exc) {
        setError(exc instanceof Error ? exc.message : String(exc));
      } finally {
        setStarting(false);
      }
    },
    [refreshHistory, watch],
  );

  const openRun = useCallback(
    async (runId: string) => {
      if (views[runId]) {
        setActiveId(runId);
        setSelectedStep(null);
        setReplaying(false);
        setTab('agent');
        return;
      }
      try {
        const response = await fetch(`/studio/runs/${encodeURIComponent(runId)}`);
        if (!response.ok) throw new Error(`Run not found (${response.status})`);
        const payload = await response.json();
        const view = runFromSnapshot(payload);
        setViews((prev) => ({ ...prev, [runId]: view }));
        setActiveId(runId);
        setSelectedStep(null);
        setReplaying(false);
        setTab('agent');
        if (view.status === 'running') watch(runId);
      } catch (exc) {
        setError(exc instanceof Error ? exc.message : String(exc));
      }
    },
    [views, watch],
  );

  const stop = useCallback(async () => {
    if (!activeId) return;
    try {
      await cancelRun(activeId);
    } catch (exc) {
      setError(exc instanceof Error ? exc.message : String(exc));
    }
  }, [activeId]);

  const activeModel = useMemo(
    () => buildRunModel(active?.events ?? []),
    [active?.events],
  );

  const live = selectedStep === null;
  const maxIndex = Math.max(0, activeModel.steps.length - 1);
  const effectiveIndex =
    activeModel.steps.length === 0
      ? -1
      : selectedStep === null
        ? maxIndex
        : Math.min(selectedStep, maxIndex);
  const currentStep = effectiveIndex >= 0 ? activeModel.steps[effectiveIndex] : null;
  const stamp = active ? verdictStamp(active, activeModel) : null;

  const elapsedMs = useMemo(() => {
    if (!active) return 0;
    const startMs = active.startedAt * 1000;
    if (active.status === 'running') return Math.max(0, now - startMs);
    if (active.finishedAt) return Math.max(0, active.finishedAt * 1000 - startMs);
    return Math.max(0, active.events[active.events.length - 1]?.elapsed_ms ?? 0);
  }, [active, now]);

  useEffect(() => {
    if (!replaying || !active || activeModel.steps.length === 0) return;
    const timer = window.setInterval(() => {
      setSelectedStep((prev) => {
        const current = prev ?? -1;
        const next = current + 1;
        if (next >= activeModel.steps.length) {
          setReplaying(false);
          return activeModel.steps.length - 1;
        }
        return next;
      });
    }, 900);
    return () => window.clearInterval(timer);
  }, [replaying, active, activeModel.steps.length]);

  const replay = useCallback(() => {
    if (activeModel.steps.length === 0) return;
    setSelectedStep(0);
    setReplaying(true);
  }, [activeModel.steps.length]);

  return (
    <div className="app">
      <RunStrip
        tab={tab}
        onTabChange={setTab}
        model={active?.model ?? health?.llm?.model ?? ''}
        elapsedMs={elapsedMs}
        running={activeRunning}
        health={health}
        history={history}
        activeId={activeId}
        onPickHistory={(runId) => void openRun(runId)}
      />

      {tab === 'agent' ? (
        <main className="agent-layout">
          <ChatPane
            mode={activeRunning && active ? active.mode : nextMode}
            view={active}
            model={activeModel}
            running={activeRunning}
            starting={starting}
            error={error}
            elapsedMs={elapsedMs}
            suggestion={SUGGESTED_PROMPT}
            selectedStep={effectiveIndex}
            onSelectStep={(idx) => {
              setReplaying(false);
              setSelectedStep(idx);
            }}
            onSend={(task) => void startRun(task, nextMode)}
            onStop={() => void stop()}
            onModeChange={setNextMode}
          />

          <BrowserPane
            view={active}
            model={activeModel}
            step={currentStep}
            live={live}
            eyes={eyes}
            onEyesChange={setEyes}
            shotUrl={shotUrl}
            verdictTone={stamp?.tone}
            verdictLabel={
              stamp ? stamp.headline.charAt(0).toUpperCase() + stamp.headline.slice(1).toLowerCase() : undefined
            }
            timeline={
              <TimelineBar
                view={active}
                model={activeModel}
                selectedIndex={effectiveIndex}
                live={live}
                onSelect={(idx) => {
                  setReplaying(false);
                  setSelectedStep(idx);
                }}
                onLive={() => {
                  setReplaying(false);
                  setSelectedStep(null);
                }}
                onReplay={replay}
                replaying={replaying}
                stamp={stamp}
                running={activeRunning}
              />
            }
          />
        </main>
      ) : (
        <main className="evidence-page">
          <div className="evidence-card">
            <h1 className="empty-state__title" style={{ marginBottom: 8 }}>
              Evidence tab
            </h1>
            <p className="empty-state__body">
              Evaluation tables (`unguarded`, `origin_only`, `guarded`), honest limitations, and
              saved run replay will be built here after you approve the Agent tab.
            </p>
          </div>
        </main>
      )}
    </div>
  );
}
