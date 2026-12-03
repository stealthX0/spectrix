/** Controller for the PBQ lab page: starting runs, autosave, silent time tracking, submit and results. */
import { useCallback, useEffect, useReducer, useRef, useState } from 'react';
import { parseCode } from '../../../shared/pbq/code';
import { MANIFEST } from '../../../shared/pbq/manifest';
import { ATTEMPTS, CONCEPT_SLOT, saveAttempt, type Attempt } from '../../../shared/pbq/progress';
import { availableTopics, topicOf } from '../../../shared/pbq/registry';
import { clearDraft, loadDraft, newRun, runReducer, saveDraft, type RunAction, type RunItem, type RunState } from '../../../shared/pbq/run';
import { SAMPLE_CODE, SAMPLE_ID, SAMPLE_VERSION } from '../../../shared/pbq/sample';
import { scorePbq, type PbqScore } from '../../../shared/pbq/scoring';
import { pickChain, pickMockTopics, pickTemplate, retryWeakTemplate } from '../../../shared/pbq/select';
import { readSlot, type SetResult } from '../../../shared/pbq/storage';
import { pushRecent } from '../../../shared/pbq/lists';
import { createRng } from '../../../shared/pbq/rng';
import { initTime, interact, pause, setHidden, settle, type TimeState } from '../../../shared/pbq/timeTracker';
import type { GeneratedPbq, Level, Mode, TopicId } from '../../../shared/pbq/types';
import { cryptoEntropy, getSession, kv, noteSubmitted, now, uid } from '../../lib/pbq/browser';
import { buildFromCode, buildPbq } from '../../lib/pbq/generateFor';

export type StartSpec =
  | { kind: 'topic'; topic: TopicId; mode: Mode; level: Level }
  | { kind: 'mixed'; mode: Mode; level: Level }
  | { kind: 'mock'; level: Level }
  | { kind: 'code'; code: string; mode: Mode; replay: boolean }
  | { kind: 'weak'; mode: Mode; level: Level; lastTemplate?: string }
  | { kind: 'sample' };

export interface RunResult { scores: PbqScore[]; attempts: Attempt[]; trimmed: boolean; saveFailed: boolean; sessionCount: number }

export const versionOf = (id: string) => (id === SAMPLE_ID ? SAMPLE_VERSION : MANIFEST.find((m) => m.id === id)?.version);
const versionsIn = (run: RunState) => {
  const versions: Record<string, number> = {};
  for (const it of run.items) { const p = parseCode(it.code); if (p.ok) for (const t of p.code.templates) versions[t.id] = t.version; }
  return versions;
};
const runReducerNullable = (s: RunState | null, a: RunAction | { type: 'set'; run: RunState | null }) => (a.type === 'set' ? a.run : s ? runReducer(s, a) : s);

export function useLab() {
  const [run, dispatchRaw] = useReducer(runReducerNullable, null);
  const [pbqs, setPbqs] = useState<GeneratedPbq[]>([]);
  const [loading, setLoading] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [result, setResult] = useState<RunResult | null>(null);
  const [lastSpec, setLastSpec] = useState<StartSpec | null>(null);
  /** The spec whose build failed, so the error banner can offer "Try again". */
  const [failedSpec, setFailedSpec] = useState<StartSpec | null>(null);
  const times = useRef<TimeState[]>([]);
  const runRef = useRef(run);
  runRef.current = run;

  const dispatch = useCallback((a: RunAction) => {
    // Switching PBQ inside a mock: stop the clock of the one being left so time is not counted twice.
    const r = runRef.current;
    if (a.type === 'item' && r && a.index !== r.index && times.current[r.index]) times.current[r.index] = pause(times.current[r.index], now());
    dispatchRaw(a);
  }, []);

  /** Any interaction (answer, focus, navigation) resumes counting for the active task. */
  const touch = useCallback((taskId?: string) => {
    const r = runRef.current;
    if (!r || r.phase === 'done') return;
    const i = r.index;
    if (!times.current[i]) times.current[i] = initTime(now());
    times.current[i] = interact(times.current[i], now(), taskId);
  }, []);

  useEffect(() => {
    const onVis = () => {
      const r = runRef.current;
      if (!r) return;
      const i = r.index;
      if (times.current[i]) times.current[i] = setHidden(times.current[i], now(), document.visibilityState === 'hidden');
    };
    document.addEventListener('visibilitychange', onVis);
    return () => document.removeEventListener('visibilitychange', onVis);
  }, []);

  // Storage refused (private mode, blocked, or full with nothing left to trim): the run still works in memory, but say so
  // instead of letting drafts and attempts vanish silently (second audit, UI fix U3).
  const [storageWarning, setStorageWarning] = useState(() => kv.degraded());
  const noteSave = (r: SetResult) => { if (r !== 'ok' || kv.degraded()) setStorageWarning(true); };

  const withTimes = (r: RunState): RunState => ({
    ...r, times: r.times.map((t, i) => { const s = times.current[i]; if (!s) return t; const x = settle(s, now()); times.current[i] = x; return { total: x.total, perTask: x.perTask }; }),
  });

  // Closing or backgrounding the tab can beat the debounce: save immediately (with settled time) on pagehide.
  useEffect(() => {
    const onHide = () => { const r = runRef.current; if (r && r.phase !== 'done') noteSave(saveDraft(kv, withTimes(r), versionsIn(r), now())); };
    window.addEventListener('pagehide', onHide);
    return () => window.removeEventListener('pagehide', onHide);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // Debounced autosave of the single resume slot.
  useEffect(() => {
    if (!run) return;
    if (run.phase === 'done') { clearDraft(kv); return; }
    const h = window.setTimeout(() => noteSave(saveDraft(kv, withTimes(run), versionsIn(run), now())), 400);
    return () => window.clearTimeout(h);
  }, [run]);

  const begin = useCallback((mode: Mode, level: Level, built: { item: RunItem; pbq: GeneratedPbq }[], spec: StartSpec) => {
    const r = newRun(uid(mode === 'mock' ? 'mock' : 'run'), mode, level, built.map((b) => b.item), built.map(() => uid('att')));
    times.current = built.map((b, i) => (i === 0 ? initTime(now(), b.pbq.tasks[0]?.id ?? null) : pause(initTime(now(), b.pbq.tasks[0]?.id ?? null), now())));
    for (const b of built) if (!b.item.isReplay && !b.item.fromEntered && !b.pbq.sample) pushRecent(kv, { templateId: b.pbq.templateIds.join('+'), parts: b.pbq.fingerprint });
    setPbqs(built.map((b) => b.pbq));
    setResult(null);
    setLastSpec(spec);
    dispatchRaw({ type: 'set', run: r });
  }, []);

  const start = useCallback(async (spec: StartSpec) => {
    setError(null); setNotice(null); setFailedSpec(null);
    setLoading('Building your PBQ');
    try {
      const rng = createRng(cryptoEntropy());
      const covered = getSession().covered as TopicId[];
      const fresh = async (ids: string[], level: Level) => {
        const r = await buildPbq(ids, cryptoEntropy(), level, true);
        if (!r.ok) throw new Error(r.error);
        return { item: { code: r.pbq.code, topic: ids.length > 1 ? 'mixed' : topicOf(ids[0]) ?? 'siem', isReplay: false, fromEntered: false }, pbq: r.pbq };
      };
      if (spec.kind === 'sample') {
        const r = await buildFromCode(SAMPLE_CODE);
        if (!r.ok) throw new Error(r.error);
        begin('practice', 1, [{ item: { code: SAMPLE_CODE, topic: 'siem', isReplay: false, fromEntered: true }, pbq: r.pbq }], spec);
      } else if (spec.kind === 'topic') {
        const last = runRef.current?.items.length === 1 ? parseCode(runRef.current.items[0].code) : null;
        const e = pickTemplate(spec.topic, rng, last?.ok ? last.code.templates[0].id : undefined);
        if (!e) throw new Error('This topic has no templates yet.');
        begin(spec.mode, spec.level, [await fresh([e.id], spec.level)], spec);
      } else if (spec.kind === 'mixed') {
        const chain = pickChain(rng, covered);
        if (!chain) throw new Error('Mixed needs at least two topics that can share a story.');
        begin(spec.mode, spec.level, [await fresh(chain.map((c) => c.id), spec.level)], spec);
      } else if (spec.kind === 'mock') {
        const topics = pickMockTopics(rng, availableTopics(), covered);
        if (topics.length < 3) throw new Error('Mock needs at least three topics.');
        const built = [];
        for (const t of topics) built.push(await fresh([pickTemplate(t, rng)!.id], spec.level));
        begin('mock', spec.level, built, spec);
      } else if (spec.kind === 'weak') {
        const pick = retryWeakTemplate(readSlot(kv, CONCEPT_SLOT), rng, spec.lastTemplate);
        if (!pick) throw new Error('No weak concepts yet. Finish a few PBQs first.');
        begin(spec.mode, spec.level, [await fresh([pick.entry.id], spec.level)], spec);
      } else if (spec.kind === 'code') {
        const r = await buildFromCode(spec.code);
        if (!r.ok) throw new Error(r.error);
        const p = parseCode(r.pbq.code);
        const ids = p.ok ? p.code.templates.map((t) => t.id) : [];
        const seen = readSlot(kv, ATTEMPTS).some((a) => a.code === r.pbq.code);
        if (r.notice) setNotice(r.notice);
        begin(spec.mode === 'mock' ? 'exam' : spec.mode, r.pbq.level, [{ item: { code: r.pbq.code, topic: ids.length > 1 ? 'mixed' : topicOf(ids[0]) ?? 'siem', isReplay: spec.replay || seen, fromEntered: true }, pbq: r.pbq }], spec);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not build a PBQ. Try another.');
      setFailedSpec(spec);
    } finally {
      setLoading(null);
    }
  }, [begin]);

  /** Restores the resume slot by regenerating each PBQ from its code (deterministic). */
  const resume = useCallback(async () => {
    const d = loadDraft(kv, now(), versionOf);
    if (d.kind !== 'ok') { if (d.kind === 'discarded') setNotice(d.reason); return; }
    setLoading('Restoring your PBQ');
    try {
      const built: GeneratedPbq[] = [];
      for (const it of d.draft.run.items) {
        const r = await buildFromCode(it.code);
        if (!r.ok) throw new Error(r.error);
        built.push(r.pbq);
      }
      times.current = d.draft.run.times.map((t, i) => (i === d.draft.run.index ? initTime(now(), null, t) : pause(initTime(now(), null, t), now())));
      setPbqs(built); setResult(null); setLastSpec(null);
      dispatchRaw({ type: 'set', run: d.draft.run });
    } catch (e) {
      clearDraft(kv);
      setError(e instanceof Error ? e.message : 'Could not restore the PBQ.');
    } finally { setLoading(null); }
  }, []);

  const submit = useCallback(() => {
    const r0 = runRef.current;
    if (!r0 || r0.phase === 'done') return;
    const r = withTimes(r0);
    const scores = r.states.map((s, i) => scorePbq(pbqs[i].tasks, s.answers, s.hints, s.mode));
    const mockId = r.mode === 'mock' ? r.runId : undefined;
    const attempts: Attempt[] = r.items.map((it, i) => {
      const p = parseCode(it.code);
      const sc = scores[i];
      const pbq = pbqs[i];
      return {
        id: r.states[i].attemptId, at: now(), ...(mockId ? { mockId } : {}), code: it.code, topic: it.topic as Attempt['topic'],
        templateIds: p.ok ? p.code.templates.map((t) => t.id) : [], versions: p.ok ? p.code.templates.map((t) => t.version) : [], seed: pbq.seed,
        level: pbq.level, mode: r.mode, isReplay: it.isReplay || !!pbq.sample, earned: sc.earned, possible: sc.possible, pct: sc.pct, elapsedMs: r.times[i].total,
        tasks: pbq.tasks.map((t, j) => ({ id: t.id, topic: t.topic, domain: t.domain, concept: t.concept, earned: sc.tasks[j].earned, points: t.points, correct: sc.tasks[j].correct, ...(r.states[i].confidence[t.id] ? { confidence: r.states[i].confidence[t.id] } : {}) })),
      };
    });
    let trimmed = false, saveFailed = false;
    for (const a of attempts) { const o = saveAttempt(kv, a); trimmed = o.trimmed > 0 || trimmed; saveFailed = o.failed || saveFailed; }
    noteSave(saveFailed ? 'error' : 'ok');
    const counted = attempts.filter((a) => !a.isReplay);
    const sess = noteSubmitted(counted.flatMap((a) => a.tasks.map((t) => t.topic)), false);
    let s = sess;
    for (let k = 0; k < counted.length; k++) s = noteSubmitted([], true);
    clearDraft(kv);
    dispatchRaw({ type: 'set', run: { ...r, phase: 'done', states: r.states.map((st) => ({ ...st, submitted: true })) } });
    setResult({ scores, attempts, trimmed, saveFailed, sessionCount: s.submitted });
  }, [pbqs]);

  const exit = useCallback(() => {
    const r = runRef.current;
    if (r && r.phase !== 'done') noteSave(saveDraft(kv, withTimes(r), versionsIn(r), now()));
    dispatchRaw({ type: 'set', run: null }); setPbqs([]); setResult(null); }, []);
  const discard = useCallback(() => { exit(); clearDraft(kv); }, [exit]);

  return { storageWarning, run, pbqs, loading, error, notice, result, lastSpec, failedSpec, dispatch, start, resume, submit, exit, discard, touch, times, setError, setNotice };
}
export type Lab = ReturnType<typeof useLab>;
