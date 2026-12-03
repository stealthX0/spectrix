/**
 * CySA+ PBQ Lab (/pbq). Everything runs in the browser: templates + seeded randomness, no network calls, progress in
 * localStorage only. See docs/pbq-architecture.md.
 */
import { Component, useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { readParams } from '../../shared/pbq/params';
import { SETTINGS, type Settings } from '../../shared/pbq/lists';
import { loadDraft } from '../../shared/pbq/run';
import { readSlot, updateSlot } from '../../shared/pbq/storage';
import { DISCLAIMER, topicInfo } from '../../shared/pbq/topics';
import type { Level, TopicId } from '../../shared/pbq/types';
import { newSession, kv, now } from '../lib/pbq/browser';
import { LOAD_FAILED } from '../lib/pbq/generateFor';
import { navigate } from '../lib/router';
import { ConfirmDialog } from './cysa/Overlays';
import { Debrief } from './pbq/Debrief';
import { History } from './pbq/History';
import { Landing } from './pbq/Landing';
import { RunView } from './pbq/RunView';
import { SettingsDialog } from './pbq/SettingsDialog';
import { Btn, Skeleton } from './pbq/ui';
import { useLab, versionOf, type StartSpec } from './pbq/useLab';

class PbqErrorBoundary extends Component<{ children: ReactNode; onReset: () => void }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="py-12 text-center">
        <p className="text-lg font-semibold">Something went wrong in the PBQ lab.</p>
        <p className="mt-1 text-muted">Your unfinished PBQ is saved on this device; you can resume it from PBQ home.</p>
        <Btn kind="primary" className="mt-3" onClick={() => { this.setState({ failed: false }); this.props.onReset(); }}>Back to PBQ home</Btn>
      </div>
    );
  }
}

export default function PbqPage() {
  const [key, setKey] = useState(0);
  return (
    <PbqErrorBoundary onReset={() => setKey((k) => k + 1)}>
      <PbqApp key={key} />
    </PbqErrorBoundary>
  );
}

function PbqApp() {
  const lab = useLab();
  const [settings, setSettingsState] = useState<Settings>(() => readSlot(kv, SETTINGS));
  const [view, setView] = useState<'home' | 'history'>('home');
  const [showSettings, setShowSettings] = useState(false);
  const [leave, setLeave] = useState<null | { href?: string; back?: boolean }>(null);
  const [tick, setTick] = useState(0);
  const root = useRef<HTMLDivElement>(null);
  const setSettings = useCallback((s: Partial<Settings>) => {
    const { value } = updateSlot(kv, SETTINGS, (cur) => ({ ...cur, ...s }));
    setSettingsState(value);
  }, []);
  const run = lab.run;
  const guarded = !!run && run.phase !== 'done' && run.mode !== 'practice';

  // URL params (untrusted): validated against whitelists, applied once, then removed from the address bar.
  useEffect(() => {
    const q = new URLSearchParams(window.location.search);
    if (![...q.keys()].length) return;
    const p = readParams((k) => q.get(k));
    if (p.rejected.length) lab.setNotice(`Ignored invalid link settings: ${p.rejected.join(', ')}.`);
    if (p.mode || p.level) setSettings({ ...(p.mode ? { mode: p.mode } : {}), ...(p.level ? { level: p.level } : {}) });
    navigate('/pbq', { replace: true });
    const m0 = p.mode ?? settings.mode;
    const mode = m0 === 'mock' ? 'exam' : m0;
    const level = (p.level ?? settings.level) as Level;
    if (p.code) lab.start({ kind: 'code', code: `${p.code.templates.map((t) => `${t.id}@${t.version}`).join('+')}/${p.code.seed}/${p.code.level}`, mode, replay: false });
    else if (p.topic === 'mixed') lab.start({ kind: 'mixed', mode, level });
    else if (p.topic) lab.start({ kind: 'topic', topic: p.topic, mode, level });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Other tabs: refresh summaries when PBQ storage changes.
  useEffect(() => {
    const on = (e: StorageEvent) => { if (!e.key || e.key.startsWith('spectrix.pbq.')) { setTick((t) => t + 1); if (e.key === SETTINGS.key) setSettingsState(readSlot(kv, SETTINGS)); } };
    window.addEventListener('storage', on);
    return () => window.removeEventListener('storage', on);
  }, []);

  // Leave protection during an in-progress exam or mock: Back button, in-app links and closing the tab.
  useEffect(() => {
    if (!guarded) return;
    window.history.pushState({ pbqGuard: true }, '', window.location.href);
    const onPop = () => { window.history.pushState({ pbqGuard: true }, '', window.location.href); setLeave({ back: true }); };
    const onUnload = (e: BeforeUnloadEvent) => { e.preventDefault(); e.returnValue = ''; };
    const onClick = (e: MouseEvent) => {
      const a = (e.target as HTMLElement).closest?.('a[href]') as HTMLAnchorElement | null;
      if (!a || root.current?.contains(a) || a.target === '_blank' || e.button !== 0 || e.metaKey || e.ctrlKey) return;
      const url = new URL(a.href, window.location.origin);
      if (url.origin !== window.location.origin) return;
      e.preventDefault(); e.stopPropagation();
      setLeave({ href: url.pathname + url.search });
    };
    window.addEventListener('popstate', onPop);
    window.addEventListener('beforeunload', onUnload);
    document.addEventListener('click', onClick, true);
    return () => { window.removeEventListener('popstate', onPop); window.removeEventListener('beforeunload', onUnload); document.removeEventListener('click', onClick, true); };
  }, [guarded]);

  const draftLoad = run ? null : loadDraft(kv, now(), versionOf);
  useEffect(() => { if (draftLoad?.kind === 'discarded') lab.setNotice(draftLoad.reason); }, [draftLoad?.kind]); // eslint-disable-line react-hooks/exhaustive-deps
  void tick;
  const draft = draftLoad?.kind === 'ok' ? draftLoad.draft : null;
  const draftTopic = draft ? draft.run.items.map((i) => (i.topic === 'mixed' ? 'Mixed' : i.code.startsWith('sample@') ? 'Sample' : topicInfo(i.topic as TopicId)?.short ?? i.topic)).join(', ') : '';

  const action = (a: 'next' | 'harder' | 'easier' | 'weak' | 'replay' | 'mock', lvl?: Level) => {
    const r = lab.run!;
    const pbq = lab.pbqs[0];
    const level = (lvl ?? (a === 'harder' ? Math.min(3, pbq.level + 1) : a === 'easier' ? Math.max(1, pbq.level - 1) : pbq.level)) as Level;
    const mode = r.mode === 'mock' ? 'exam' : r.mode;
    if (a === 'replay') return lab.start({ kind: 'code', code: r.items[0].code, mode, replay: true });
    if (a === 'mock') return lab.start({ kind: 'mock', level });
    if (a === 'weak') return lab.start({ kind: 'weak', mode, level, lastTemplate: pbq.templateIds[0] });
    const spec: StartSpec | null = lab.lastSpec;
    if (spec?.kind === 'mixed' || r.items[0].topic === 'mixed') return lab.start({ kind: 'mixed', mode, level });
    if (r.mode === 'mock') return lab.start({ kind: 'mock', level });
    if (pbq.sample) return lab.start({ kind: 'topic', topic: 'siem', mode: 'practice', level: 1 });
    return lab.start({ kind: 'topic', topic: (r.items[0].topic as TopicId), mode, level });
  };

  const confirmLeave = () => {
    const l = leave;
    setLeave(null);
    lab.exit();
    if (l?.href) navigate(l.href);
    else if (l?.back) window.setTimeout(() => window.history.go(-2), 0);
  };

  let body: ReactNode;
  if (lab.loading) body = <div aria-busy="true" className="space-y-4"><p className="text-muted">{lab.loading}…</p><div className="grid gap-4 lg:grid-cols-2"><Skeleton lines={10} /><Skeleton lines={6} /></div></div>;
  else if (run && run.phase === 'done' && lab.result) body = <Debrief lab={lab} settings={settings} setSettings={setSettings} onHome={() => { lab.exit(); setView('home'); }} onAction={action} />;
  else if (run) body = (
    <>
      {lab.pbqs[0]?.sample && !settings.coachSeen && (
        <div role="note" className="mb-3 rounded-2xl border border-sky/40 bg-sky/5 p-3 text-sm">
          <p className="font-semibold">Quick tour</p>
          <ul className="ml-5 list-disc"><li>Exhibits are on the left (or behind the Exhibits switch on a phone). Tap a line number to mark a line.</li><li>Answer each task, use Prev/Next, then Submit. In Practice you can ask for hints (each costs 10%).</li><li>After you submit, the debrief explains every answer and highlights the evidence lines.</li></ul>
          <Btn kind="ghost" className="mt-1" onClick={() => setSettings({ coachSeen: true })}>Dismiss tour</Btn>
        </div>
      )}
      <RunView lab={lab} settings={settings} setSettings={setSettings} onExit={() => (guarded ? setLeave({}) : lab.exit())} onOpenSettings={() => setShowSettings(true)} />
    </>
  );
  else if (view === 'history') body = <History onBack={() => setView('home')} onReplay={(code) => lab.start({ kind: 'code', code, mode: settings.mode === 'mock' ? 'exam' : settings.mode, replay: true })} />;
  else body = (
    <Landing settings={settings} setSettings={setSettings} draft={draft} draftTopic={draftTopic} onResume={lab.resume} onDiscard={() => { lab.discard(); setTick((t) => t + 1); }}
      onStart={lab.start} onHistory={() => setView('history')} onSettings={() => setShowSettings(true)} onNewSession={() => { newSession(); lab.setNotice('A new session started: topics are no longer treated as covered.'); }} nowMs={now()} />
  );

  return (
    <div ref={root} id="pbq-root" className="min-h-[60dvh]">
      {(lab.error || lab.notice) && (
        <div role="alert" className={`mb-3 rounded-xl border p-3 text-sm ${lab.error ? 'border-rose/50 bg-rose/5' : 'border-sky/40 bg-sky/5'}`}>
          <p>{lab.error ?? lab.notice}</p>
          <div className="mt-1 flex gap-2">
            {lab.error === LOAD_FAILED && <Btn kind="primary" onClick={() => window.location.reload()}>Could not load, tap to reload</Btn>}
            {lab.error && lab.error !== LOAD_FAILED && run === null && lab.failedSpec && lab.failedSpec.kind !== 'code' && lab.failedSpec.kind !== 'weak' && <Btn onClick={() => { const f = lab.failedSpec!; lab.setError(null); lab.start(f); }}>Try again</Btn>}
            <Btn kind="ghost" onClick={() => { lab.setError(null); lab.setNotice(null); }}>Dismiss</Btn>
          </div>
        </div>
      )}
      {lab.storageWarning && (
        <p role="status" className="mb-3 rounded-xl border border-amber/30 bg-amber/10 p-3 text-sm text-amber">This browser is not letting the page save (private mode, blocked or full storage). PBQs still work, but drafts and results are not kept after this tab closes.</p>
      )}
      {body}
      {showSettings && <SettingsDialog settings={settings} set={setSettings} onClose={() => setShowSettings(false)} />}
      {leave && (
        <ConfirmDialog title="Leave this exam?" confirmLabel="Leave" cancelLabel="Stay" onConfirm={confirmLeave} onCancel={() => setLeave(null)}>
          {lab.storageWarning ? 'This browser is not letting the page save, so leaving now loses your answers.' : 'Your answers are saved on this device and you can resume from PBQ home within 24 hours.'}
        </ConfirmDialog>
      )}
      {run && <p className="mt-6 text-xs text-faint">{DISCLAIMER}</p>}
    </div>
  );
}
