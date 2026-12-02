import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Card, Empty, ErrorBox, PageHeader, Spinner } from '../components/ui';
import { Icon } from '../components/icons';
import { Link, navigate, useLocation, useQueryParam } from '../lib/router';
import { DataError, imageUrl, loadIndex, loadSet } from '../lib/cysa/data';
import {
  PASS_THRESHOLD, addActiveTime, answer, bestScores, breakdown, countOptions, counts, finish, formatDuration, goTo, isCorrect, isMulti,
  lastAttempt, newAttempt, passed, pickQuestions, questionState, retryIds, toHistory, type Attempt,
} from '../lib/cysa/quiz';
import {
  attemptKey, browserStore, clearAllProgress, clearAttempt, findHistory, loadAttempt, loadHistory, peekAttempt, recordFinished, saveAttempt,
} from '../lib/cysa/store';
import { DOMAIN_NAMES, OBJECTIVE_NAMES, SET_IDS, SET_TITLES, isPracticeSet, type ChoiceKey, type Question, type SetFile, type SetId, type SetIndex } from '../lib/cysa/types';
import { QuestionView } from './cysa/QuestionView';
import { BarButton, BottomBar, ConfirmDialog, GridSheet } from './cysa/Overlays';

/**
 * CySA+ Study. Routes:
 *   /cysa                                   six quiz cards
 *   /cysa/:set                              setup (count, shuffle, resume or start new)
 *   /cysa/:set/quiz                         the in-progress attempt
 *   /cysa/:set/results/:attempt             results of a finished attempt
 *   /cysa/:set/review/:attempt?f=incorrect  read-only review
 * Static: no network calls besides loading the app's own bundled data and images.
 */
const store = browserStore;
const isSet = (s: string | undefined): s is SetId => !!s && (SET_IDS as readonly string[]).includes(s);
const dateFmt = (t: number) => new Date(t).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
const dateTimeFmt = (t: number) => new Date(t).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' });
const pctFmt = (p: number) => `${Math.round(p * 100)}%`;
/** No input for this long and the clock stops counting active time. */
const IDLE_MS = 5 * 60_000;

export default function CysaStudyPage({ set, view, attempt }: { set?: string; view?: string; attempt?: string }) {
  if (!set) return <Landing />;
  if (!isSet(set)) return <NotFoundSet />;
  if (!view) return <Setup set={set} />;
  if (view === 'quiz') return <Runner set={set} />;
  if (view === 'results' && attempt) return <Results set={set} attemptId={attempt} />;
  if (view === 'review' && attempt) return <Review set={set} attemptId={attempt} />;
  return <NotFoundSet />;
}

function NotFoundSet() {
  return <Empty>That quiz does not exist. <Link to="/cysa" className="text-teal hover:underline">Back to CySA+ Study</Link></Empty>;
}

function Shell({ children, wide = false }: { children: ReactNode; wide?: boolean }) {
  return <div className={`mx-auto ${wide ? 'max-w-5xl' : 'max-w-3xl'}`}>{children}</div>;
}

/** Loads the set index; `undefined` while loading, `null` when the data is not installed. */
function useIndex(): { index: SetIndex | null | undefined; error: string | null } {
  const [index, setIndex] = useState<SetIndex | null | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    loadIndex().then((i) => live && setIndex(i)).catch((e) => live && setError(e instanceof Error ? e.message : String(e)));
    return () => { live = false; };
  }, []);
  return { index, error };
}

function useSet(set: SetId): { data: SetFile | null; error: DataError | Error | null } {
  const [data, setData] = useState<SetFile | null>(null);
  const [error, setError] = useState<DataError | Error | null>(null);
  useEffect(() => {
    let live = true;
    setError(null);
    loadSet(set).then((d) => live && setData(d)).catch((e) => live && setError(e instanceof Error ? e : new Error(String(e))));
    return () => { live = false; };
  }, [set]);
  return { data, error };
}

/** Load failures are retried with a page reload: after a deploy the old data chunks no longer exist. */
function LoadError({ message }: { message: string }) {
  return <ErrorBox error={{ message }} onRetry={() => window.location.reload()} />;
}

function NotInstalled() {
  return (
    <Empty>
      <p className="mb-1 font-medium text-fg">Question data not installed on this build.</p>
      <p>The generated question files (src/data/cysa/) are missing from this build. See docs/cysa-study.md to regenerate them.</p>
    </Empty>
  );
}

const header = <PageHeader icon="cap" title="CySA+ Study" blurb="CompTIA CySA+ (CS0-003) practice: quiz each domain or take a full practice test. Progress stays in this browser." />;

// ---------------------------------------------------------------------------------------------------------------
// Landing

function Landing() {
  const { index, error } = useIndex();
  const [confirmClear, setConfirmClear] = useState(false);
  const [cleared, setCleared] = useState<number | null>(null);
  const [tick, setTick] = useState(0);
  const sets = index?.sets ?? [];
  const info = useMemo(() => {
    void tick;
    return new Map(SET_IDS.map((s) => [s, { history: loadHistory(store, s), inProgress: peekAttempt(store, s) }]));
  }, [tick]);

  return (
    <Shell wide>
      {header}
      {error && <LoadError message={error} />}
      {index === undefined && !error && <Spinner label="Loading quizzes" />}
      {index === null && <NotInstalled />}
      {index && (
        <>
          <ul className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {SET_IDS.map((s) => {
              const entry = sets.find((x) => x.set === s);
              const { history, inProgress } = info.get(s)!;
              const resumable = inProgress && entry && inProgress.version === entry.version ? inProgress : null;
              const best = [...bestScores(history).values()].sort((a, b) => a.attempt.countKey - b.attempt.countKey);
              const last = lastAttempt(history);
              return (
                <li key={s}>
                  <section className="flex h-full flex-col rounded-xl border border-line bg-panel/90 p-4">
                    <h2 className="text-base font-semibold text-fg">{SET_TITLES[s]}</h2>
                    <p className="mt-0.5 text-sm text-muted">{entry ? `${entry.count} questions` : 'Not available in this build'}</p>
                    <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
                      <dt className="text-muted">Best</dt>
                      <dd>{best.length ? best.map((b) => `${pctFmt(b.pct)} (${b.attempt.countKey === entry?.count ? 'all' : b.attempt.countKey} q)`).join(' · ') : '—'}</dd>
                      <dt className="text-muted">Last attempt</dt>
                      <dd>{last?.attempt.finishedAt ? `${dateFmt(last.attempt.finishedAt)} · ${pctFmt(last.pct)}` : '—'}</dd>
                    </dl>
                    <div className="mt-auto flex flex-wrap gap-2 pt-4">
                      {resumable && (
                        <Link to={`/cysa/${s}/quiz`} className="flex min-h-12 flex-1 sm:flex-none sm:min-w-32 sm:px-6 touch-manipulation items-center justify-center rounded-xl bg-teal px-4 font-semibold text-on-accent">
                          Resume ({resumable.position + 1}/{resumable.questionIds.length})
                        </Link>
                      )}
                      {entry && (
                        <Link to={`/cysa/${s}`} className={`flex min-h-12 flex-1 sm:flex-none sm:min-w-32 sm:px-6 touch-manipulation items-center justify-center rounded-xl px-4 font-medium ${resumable ? 'border border-line2 text-fg' : 'bg-teal font-semibold text-on-accent'}`}>
                          {resumable ? 'New attempt' : 'Start'}
                        </Link>
                      )}
                    </div>
                  </section>
                </li>
              );
            })}
          </ul>
          <div className="mt-6 flex flex-wrap items-center gap-3 text-sm text-muted">
            <button type="button" onClick={() => setConfirmClear(true)} className="min-h-12 touch-manipulation rounded-xl border border-line2 px-4 text-fg hover:bg-overlay/[.04]">Clear CySA+ progress</button>
            {cleared !== null && <span role="status">Cleared {cleared} saved item{cleared === 1 ? '' : 's'}.</span>}
          </div>
          <p className="mt-3 text-sm text-muted">No timer and no time limit. Progress, history and best scores are kept only in this browser&apos;s local storage.</p>
        </>
      )}
      {confirmClear && (
        <ConfirmDialog title="Clear CySA+ progress?" confirmLabel="Clear progress" danger onCancel={() => setConfirmClear(false)}
          onConfirm={() => { setCleared(clearAllProgress(store)); setConfirmClear(false); setTick((t) => t + 1); }}>
          This removes in-progress quizzes, past results and best scores for every CySA+ quiz in this browser. It cannot be undone.
        </ConfirmDialog>
      )}
    </Shell>
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Setup

function Setup({ set }: { set: SetId }) {
  const { index, error } = useIndex();
  const entry = index?.sets.find((s) => s.set === set);
  const practice = isPracticeSet(set);
  const [loaded, setLoaded] = useState<ReturnType<typeof loadAttempt> | null>(null);
  const [count, setCount] = useState<number | null>(null);
  const [shuffle, setShuffle] = useState(true);
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);
  const [confirmNew, setConfirmNew] = useState(false);

  useEffect(() => { if (entry) setLoaded(loadAttempt(store, set, entry.version)); }, [entry, set]);
  const options = entry ? countOptions(entry.count) : [];
  const chosen = count ?? options[0]?.count ?? 0;

  const start = useCallback(async () => {
    setStarting(true);
    setStartError(null);
    try {
      const data = await loadSet(set);
      const ids = data.questions.map((q) => q.id);
      const total = practice ? ids.length : Math.min(chosen, ids.length);
      const picked = practice ? ids : pickQuestions(ids, total, shuffle);
      const a = newAttempt({ set, version: data.version, questionIds: picked, shuffle: practice ? false : shuffle, countKey: total, now: Date.now() });
      saveAttempt(store, a);
      navigate(`/cysa/${set}/quiz`);
    } catch (e) {
      setStartError(e instanceof Error ? e.message : String(e));
      setStarting(false);
    }
  }, [set, practice, chosen, shuffle]);

  const resumable = loaded?.status === 'ok' ? loaded.attempt : null;
  const history = useMemo(() => loadHistory(store, set), [set]);

  return (
    <Shell>
      <Link to="/cysa" className="mb-3 inline-flex min-h-10 items-center gap-1 text-sm text-teal hover:underline"><Icon name="arrow" size={14} className="rotate-180" /> CySA+ Study</Link>
      <h1 className="mb-1 text-xl font-semibold">{SET_TITLES[set]}</h1>
      {error && <LoadError message={error} />}
      {index === undefined && !error && <Spinner label="Loading" />}
      {index === null && <NotInstalled />}
      {index && !entry && <NotInstalled />}
      {entry && (
        <>
          <p className="mb-5 text-base text-muted">{entry.count} questions{practice ? ', asked in the original order.' : '.'} No time limit.</p>
          {loaded?.status === 'stale' && <p role="status" className="mb-4 rounded-xl border border-amber/30 bg-amber/10 p-3 text-sm text-amber">Your in-progress attempt was discarded because the question data for this quiz has changed. Past results are still listed below.</p>}
          {loaded?.status === 'corrupt' && <p role="status" className="mb-4 rounded-xl border border-amber/30 bg-amber/10 p-3 text-sm text-amber">A saved attempt could not be read and was discarded.</p>}
          {resumable && (
            <Card title="In progress" className="mb-5">
              <p className="mb-3 text-base">You have an unfinished attempt: question {resumable.position + 1} of {resumable.questionIds.length}, {Object.keys(resumable.answers).length} answered.</p>
              <Link to={`/cysa/${set}/quiz`} className="flex min-h-12 w-full touch-manipulation items-center justify-center rounded-xl bg-teal px-4 font-semibold text-on-accent sm:inline-flex sm:w-auto sm:min-w-32 sm:px-6">Resume</Link>
              <p className="mt-3 text-sm text-muted">{practice ? 'Or start again from question 1' : 'Or choose new settings below and start a new attempt'} (the unfinished attempt is discarded).</p>
            </Card>
          )}
          {!practice && (
            <fieldset className="mb-5">
              <legend className="mb-2 text-sm font-medium text-muted">Number of questions</legend>
              <div role="radiogroup" className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                {options.map((o) => (
                  <button key={o.count} type="button" role="radio" aria-checked={chosen === o.count} onClick={() => setCount(o.count)}
                    className={`min-h-12 touch-manipulation rounded-xl border px-3 text-base font-medium ${chosen === o.count ? 'border-teal bg-teal/15 text-teal' : 'border-line2 text-fg'}`}>
                    {o.label}
                  </button>
                ))}
              </div>
            </fieldset>
          )}
          {!practice && (
            <label className="mb-6 flex min-h-12 cursor-pointer touch-manipulation items-center justify-between gap-3 rounded-xl border border-line2 px-4">
              <span><span className="block text-base text-fg">Shuffle questions</span><span className="block text-xs text-muted">{shuffle ? 'A random sample in random order. Choice order is never changed.' : 'The first questions in the book’s order.'}</span></span>
              <input type="checkbox" checked={shuffle} onChange={(e) => setShuffle(e.target.checked)} className="size-6 accent-teal" />
            </label>
          )}
          {startError && <div className="mb-4"><LoadError message={startError} /></div>}
          <button type="button" disabled={starting} onClick={() => (resumable ? setConfirmNew(true) : void start())}
            className={`min-h-12 w-full touch-manipulation rounded-xl px-4 text-base disabled:opacity-50 sm:w-auto sm:min-w-40 sm:px-8 ${resumable ? 'border border-line2 text-fg hover:bg-overlay/[.04]' : 'bg-teal font-semibold text-on-accent'}`}>
            {starting ? 'Loading questions…' : resumable ? 'Start new attempt' : 'Start'}
          </button>
        </>
      )}
      {entry && history.length > 0 && (
        <section aria-labelledby="cysa-history" className="mt-8">
          <h2 id="cysa-history" className="mb-2 text-sm font-medium text-muted">Past attempts ({history.length})</h2>
          <ul className="divide-y divide-line overflow-hidden rounded-xl border border-line">
            {history.map((h) => (
              <li key={h.attempt.id}>
                <Link to={`/cysa/${set}/results/${h.attempt.id}`} className="flex min-h-12 items-center gap-3 px-4 py-2 text-base hover:bg-overlay/[.04]">
                  <span className={`w-14 shrink-0 font-mono font-semibold ${passed(h.pct) ? 'text-green' : 'text-fg'}`}>{pctFmt(h.pct)}</span>
                  <span className="min-w-0 flex-1 text-sm text-muted">
                    {h.attempt.finishedAt ? dateTimeFmt(h.attempt.finishedAt) : ''} · {h.correct}/{h.total}{h.attempt.mode === 'retry' ? ' · retry' : ''}{h.attempt.version !== entry.version ? ' · older data' : ''}
                  </span>
                  <Icon name="arrow" size={16} className="shrink-0 text-faint" />
                </Link>
              </li>
            ))}
          </ul>
        </section>
      )}
      {confirmNew && (
        <ConfirmDialog title="Discard the unfinished attempt?" confirmLabel="Discard and start" danger onCancel={() => setConfirmNew(false)}
          onConfirm={() => { clearAttempt(store, set); setConfirmNew(false); setLoaded({ status: 'none' }); void start(); }}>
          Your answers in the unfinished attempt will be lost.
        </ConfirmDialog>
      )}
    </Shell>
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Quiz runner

function useQuestionMap(data: SetFile | null) {
  return useMemo(() => new Map<string, Question>((data?.questions ?? []).map((q) => [q.id, q])), [data]);
}

/** Scrolls so the top of the question is just below the sticky header. */
function scrollToQuestion(el: HTMLElement | null) {
  if (!el) return;
  const header = document.getElementById('layout-header')?.getBoundingClientRect().height ?? 0;
  const reduce = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
  window.scrollTo({ top: Math.max(0, el.getBoundingClientRect().top + window.scrollY - header - 12), behavior: reduce ? 'auto' : 'smooth' });
}

function Runner({ set }: { set: SetId }) {
  const { data, error } = useSet(set);
  const byId = useQuestionMap(data);
  const [attempt, setAttempt] = useState<Attempt | null | undefined>(undefined);
  const [notice, setNotice] = useState<string | null>(null);
  const [pending, setPending] = useState<ChoiceKey[]>([]);
  const [announce, setAnnounce] = useState('');
  const [confirmFinish, setConfirmFinish] = useState(false);
  const [grid, setGrid] = useQueryParam('grid');
  const top = useRef<HTMLDivElement>(null);
  const attemptRef = useRef<Attempt | null>(null);
  const lastTick = useRef<number>(Date.now());
  const lastInput = useRef<number>(Date.now());
  const [degraded, setDegraded] = useState(store.degraded());

  // Load (or reject) the saved attempt once the data is here.
  useEffect(() => {
    if (!data) return;
    const l = loadAttempt(store, set, data.version);
    if (l.status === 'ok' && l.attempt.questionIds.every((id) => byId.has(id))) setAttempt(l.attempt);
    else {
      if (l.status === 'ok') clearAttempt(store, set);
      setNotice(l.status === 'stale' ? 'Your in-progress attempt was discarded because the question data for this quiz has changed.' : null);
      setAttempt(null);
    }
  }, [data, set, byId]);

  // A grid left open by a reload is closed without adding history.
  useEffect(() => { if (grid) setGrid(null, true); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const commit = useCallback((next: Attempt) => {
    attemptRef.current = next;
    setAttempt(next);
    if (!saveAttempt(store, next)) setDegraded(true);
  }, []);

  /** Time since the last tick that counts as active: the page was visible and the user did something in the last 5 minutes. */
  const activeSince = (now: number) => Math.max(0, Math.min(now, lastInput.current + IDLE_MS) - lastTick.current);

  // Active time: counted only while the page is visible and in use, saved with the attempt.
  const flushTime = useCallback(() => {
    const now = Date.now();
    const a = attemptRef.current;
    const ms = activeSince(now);
    if (a && document.visibilityState === 'visible' && ms > 0) commit(addActiveTime(a, ms));
    lastTick.current = now;
  }, [commit]);
  useEffect(() => {
    const touch = () => { lastInput.current = Date.now(); };
    const evs = ['pointerdown', 'keydown', 'wheel', 'touchmove', 'scroll'] as const;
    for (const e of evs) window.addEventListener(e, touch, { passive: true });
    return () => { for (const e of evs) window.removeEventListener(e, touch); };
  }, []);

  // Another tab changed this quiz: follow it instead of overwriting it with this tab's older copy.
  useEffect(() => {
    if (!data) return;
    const onStorage = (e: StorageEvent) => {
      if (e.key !== null && e.key !== attemptKey(set)) return;
      const l = loadAttempt(store, set, data.version);
      if (l.status === 'ok' && l.attempt.questionIds.every((id) => byId.has(id))) { attemptRef.current = l.attempt; setAttempt(l.attempt); }
      else { attemptRef.current = null; setNotice('This quiz was finished or replaced in another tab.'); setAttempt(null); }
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, [data, set, byId]);
  useEffect(() => { attemptRef.current = attempt ?? null; }, [attempt]);
  useEffect(() => {
    if (!attempt) return;
    lastTick.current = Date.now();
    const iv = window.setInterval(flushTime, 15_000);
    const onVis = () => {
      if (document.visibilityState === 'hidden') {
        const a = attemptRef.current;
        if (a) commit(addActiveTime(a, activeSince(Date.now())));
      } else lastInput.current = Date.now();
      lastTick.current = Date.now();
    };
    const onHide = () => { const a = attemptRef.current; if (a && document.visibilityState === 'visible') saveAttempt(store, addActiveTime(a, activeSince(Date.now()))); };
    document.addEventListener('visibilitychange', onVis);
    window.addEventListener('pagehide', onHide);
    return () => { window.clearInterval(iv); document.removeEventListener('visibilitychange', onVis); window.removeEventListener('pagehide', onHide); flushTime(); };
  }, [attempt === null || attempt === undefined]); // eslint-disable-line react-hooks/exhaustive-deps

  // No accidental pull-to-refresh while answering.
  useEffect(() => {
    const el = document.documentElement;
    const prev = el.style.overscrollBehaviorY;
    el.style.overscrollBehaviorY = 'contain';
    return () => { el.style.overscrollBehaviorY = prev; };
  }, []);

  const pos = attempt?.position ?? 0;
  const qid = attempt?.questionIds[pos];
  const q = qid ? byId.get(qid) : undefined;
  const last = attempt ? pos === attempt.questionIds.length - 1 : false;
  const answered = !!(q && attempt?.answers[q.id]?.length);

  // New question: reset multi-select picks and scroll to its top.
  const firstRender = useRef(true);
  useEffect(() => {
    setPending([]);
    if (firstRender.current) { firstRender.current = false; return; }
    scrollToQuestion(top.current);
    top.current?.querySelector<HTMLElement>('h2')?.focus({ preventScroll: true });
  }, [pos]);

  const move = useCallback((to: number) => { const a = attemptRef.current; if (a) commit(goTo(a, to)); }, [commit]);

  const lock = useCallback((keys: ChoiceKey[]) => {
    const a = attemptRef.current;
    if (!a || !q) return;
    const next = answer(a, q.id, keys);
    if (next === a) return;
    commit(next);
    const ok = isCorrect(next.answers[q.id], q.correct);
    setAnnounce(ok ? `Correct. ${q.correct.join(' and ')} is right.` : `Incorrect. The correct answer is ${q.correct.join(' and ')}.`);
  }, [q, commit]);

  const choose = useCallback((key: ChoiceKey) => {
    if (!q || answered) return;
    if (!isMulti(q)) { lock([key]); return; }
    setPending((p) => (p.includes(key) ? p.filter((k) => k !== key) : p.length < q.correct.length ? [...p, key] : p));
  }, [q, answered, lock]);

  const c = useMemo(() => (attempt ? counts(attempt, byId) : null), [attempt, byId]);

  const doFinish = useCallback(() => {
    const a = attemptRef.current;
    if (!a) return;
    const done = finish(addActiveTime(a, activeSince(Date.now())), Date.now());
    recordFinished(store, toHistory(done, byId));
    attemptRef.current = null;
    navigate(`/cysa/${set}/results/${done.id}`, { replace: true });
  }, [byId, set]);

  const requestFinish = useCallback(() => {
    if (c && c.unanswered > 0) {
      if (grid) window.history.back(); // close the sheet, then confirm
      setConfirmFinish(true);
    } else doFinish(); // replaces the current entry (the open grid included) with the results
  }, [c, doFinish, grid]);

  const primary = useCallback(() => (last ? requestFinish() : move(pos + 1)), [last, requestFinish, move, pos]);

  // Desktop keyboard: A–D or 1–4 choose, arrows move.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.altKey || e.ctrlKey || e.metaKey || confirmFinish || grid) return;
      const t = e.target as HTMLElement | null;
      if (t && (t.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName))) return;
      const k = e.key.toUpperCase();
      const map: Record<string, ChoiceKey> = { A: 'A', B: 'B', C: 'C', D: 'D', 1: 'A', 2: 'B', 3: 'C', 4: 'D' };
      if (map[k]) { e.preventDefault(); choose(map[k]); }
      else if (e.key === 'ArrowLeft' && pos > 0) { e.preventDefault(); move(pos - 1); }
      else if (e.key === 'ArrowRight' && !last) { e.preventDefault(); move(pos + 1); }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [choose, move, pos, last, confirmFinish, grid]);

  // Nothing in progress (finished, discarded or never started, e.g. Back from the results page): go to setup.
  useEffect(() => { if (attempt === null && !notice) navigate(`/cysa/${set}`, { replace: true }); }, [attempt, notice, set]);

  if (error) return <Shell>{error instanceof DataError && error.kind === 'missing' ? <NotInstalled /> : <LoadError message={error.message} />}</Shell>;
  if (!data || attempt === undefined) return <Shell><Spinner label="Loading questions" /></Shell>;
  if (attempt === null && !notice) return null; // redirecting to setup
  if (attempt === null || !q || !c) {
    return (
      <Shell>
        {notice && <p role="status" className="mb-4 rounded-xl border border-amber/30 bg-amber/10 p-3 text-sm text-amber">{notice}</p>}
        <Empty>No quiz in progress. <Link to={`/cysa/${set}`} className="text-teal hover:underline">Start one</Link></Empty>
      </Shell>
    );
  }

  const states = attempt.questionIds.map((id) => { const x = byId.get(id); return x ? questionState(attempt, x) : 'unvisited'; });
  return (
    <Shell>
      <h1 className="sr-only">{data.title}</h1>
      <Link to="/cysa" className="mb-2 inline-flex min-h-10 items-center gap-1 text-sm text-teal hover:underline">
        <Icon name="arrow" size={14} className="rotate-180" /> Exit{!degraded && <span className="text-muted">· progress is saved</span>}
      </Link>
      {degraded && <p role="status" className="mb-4 rounded-xl border border-amber/30 bg-amber/10 p-3 text-sm text-amber">This browser is not letting the page save progress (private mode, blocked or full storage). The quiz works, but closing this tab loses it.</p>}
      <div ref={top} className="scroll-mt-20 pb-28 lg:pb-0">
        <QuestionView q={q} position={pos} total={attempt.questionIds.length} setTitle={data.title} answer={attempt.answers[q.id]} pending={pending}
          onChoose={choose} onSubmit={() => lock(pending)} loadImage={imageUrl} />
      </div>
      <p aria-hidden="true" className="mt-4 hidden text-sm text-muted [@media(hover:hover)_and_(pointer:fine)]:block">Keys: A–D or 1–4 to answer · ← → to move</p>
      <p aria-live="polite" className="sr-only">{announce}</p>
      <BottomBar>
        <BarButton onClick={() => move(pos - 1)} disabled={pos === 0} label="Previous question"><Icon name="arrow" size={18} className="rotate-180" /><span className="hidden sm:inline">Back</span></BarButton>
        <BarButton onClick={() => setGrid('1')} label="Question grid"><Icon name="grid" size={18} /><span className="hidden sm:inline">Grid</span></BarButton>
        <BarButton primary onClick={primary}>{last ? 'Finish' : answered ? <>Next <Icon name="arrow" size={18} /></> : <>Skip <Icon name="arrow" size={18} /></>}</BarButton>
      </BottomBar>
      {grid && (
        <GridSheet states={states} current={pos} counts={c} onClose={() => window.history.back()} onFinish={requestFinish}
          onJump={(i) => { window.history.back(); move(i); }} />
      )}
      {confirmFinish && (
        <ConfirmDialog title="Finish the quiz?" confirmLabel="Finish anyway" cancelLabel="Keep going" onCancel={() => setConfirmFinish(false)} onConfirm={() => { setConfirmFinish(false); doFinish(); }}>
          {c.unanswered} question{c.unanswered === 1 ? ' is' : 's are'} unanswered ({c.skipped} skipped, {c.unvisited} not seen). Unanswered questions count as incorrect.
        </ConfirmDialog>
      )}
    </Shell>
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Results

function useHistoryEntry(set: SetId, attemptId: string) {
  return useMemo(() => findHistory(store, set, attemptId), [set, attemptId]);
}

function Results({ set, attemptId }: { set: SetId; attemptId: string }) {
  const entry = useHistoryEntry(set, attemptId);
  const { data, error } = useSet(set);
  const byId = useQuestionMap(data);
  const [pendingStart, setPendingStart] = useState<{ ids: string[]; mode: 'full' | 'retry' } | null>(null);
  if (!entry) return <Shell><Empty>That result is no longer saved. <Link to="/cysa" className="text-teal hover:underline">Back to CySA+ Study</Link></Empty></Shell>;
  const a = entry.attempt;
  const current = data && data.version === a.version;
  const c = current ? counts(a, byId) : null;
  const pct = entry.pct;
  const unanswered = c ? c.unanswered : entry.total - Object.keys(a.answers).length;
  const rows = current ? breakdown(a, byId, isPracticeSet(set) ? 'domain' : 'objective') : [];

  const startWith = (ids: string[], mode: 'full' | 'retry', confirmed = false) => {
    if (!data) return;
    if (!confirmed && peekAttempt(store, set)) { setPendingStart({ ids, mode }); return; }
    const next = newAttempt({ set, version: data.version, questionIds: ids, mode, shuffle: a.shuffle, countKey: mode === 'full' ? a.countKey : ids.length, now: Date.now() });
    saveAttempt(store, next);
    navigate(`/cysa/${set}/quiz`);
  };
  const retry = current ? retryIds(a, byId) : [];

  return (
    <Shell>
      <Link to="/cysa" className="mb-3 inline-flex min-h-10 items-center gap-1 text-sm text-teal hover:underline"><Icon name="arrow" size={14} className="rotate-180" /> CySA+ Study</Link>
      <h1 className="mb-1 text-xl font-semibold">{SET_TITLES[set]}</h1>
      <p className="mb-4 text-sm text-muted">{a.mode === 'retry' ? 'Retry of incorrect and unanswered questions · ' : ''}{a.finishedAt ? `Finished ${dateFmt(a.finishedAt)}` : ''}</p>
      <section aria-label="Score" className="mb-5 rounded-2xl border border-line bg-panel p-5 text-center">
        <p className="font-mono text-6xl font-semibold text-fg">{pctFmt(pct)}</p>
        <p className={`mt-2 inline-flex items-center gap-1 text-sm font-medium ${passed(pct) ? 'text-green' : 'text-amber'}`}>
          <Icon name={passed(pct) ? 'check' : 'info'} size={15} /> {passed(pct) ? 'Pass' : 'Below pass mark'} (indicative, {Math.round(PASS_THRESHOLD * 100)}% threshold)
        </p>
        <dl className="mt-4 grid grid-cols-2 gap-3 text-left text-base sm:grid-cols-5">
          <Stat label="Questions" value={entry.total} />
          <Stat label="Correct" value={entry.correct} />
          <Stat label="Incorrect" value={c ? c.incorrect : entry.total - entry.correct - unanswered} />
          <Stat label="Unanswered" value={unanswered} />
          <Stat label="Active time" value={formatDuration(a.activeMs)} wide />
        </dl>
        <p className="mt-3 text-xs text-muted">Score = correct ÷ all questions; unanswered count as incorrect. CompTIA uses scaled scoring, so the pass mark here is only a rough guide.</p>
      </section>

      {error && <div className="mb-5"><LoadError message={error.message} /></div>}
      {data && !current && <p role="status" className="mb-5 rounded-xl border border-amber/30 bg-amber/10 p-3 text-sm text-amber">The question data has changed since this attempt, so it can no longer be reviewed or retaken. Its score is kept.</p>}
      {rows.length > 0 && (
        <Card title={isPracticeSet(set) ? 'By domain' : 'By objective'} className="mb-5">
          <table className="w-full text-sm">
            <thead><tr className="text-left text-muted"><th className="pb-1 font-medium">{isPracticeSet(set) ? 'Domain' : 'Objective'}</th><th className="pb-1 pl-3 text-right font-medium">Correct</th><th className="pb-1 pl-3 text-right font-medium">Score</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.key} className="border-t border-line"><td className="py-1.5 pr-3">{r.label}{rowName(r.key, isPracticeSet(set)) && <span className="block text-xs text-muted">{rowName(r.key, isPracticeSet(set))}</span>}</td><td className="py-1.5 pl-3 text-right font-mono">{r.correct}/{r.total}</td><td className="py-1.5 pl-3 text-right font-mono">{pctFmt(r.correct / r.total)}</td></tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}

      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        <ActionLink to={`/cysa/${set}/review/${a.id}`} disabled={!current}>Review all</ActionLink>
        <ActionLink to={`/cysa/${set}/review/${a.id}?f=incorrect`} disabled={!current || entry.correct === entry.total}>Review incorrect only</ActionLink>
        <ActionButton onClick={() => startWith(a.questionIds, a.mode)} disabled={!current}>Retake same questions</ActionButton>
        <ActionLink to={`/cysa/${set}`}>New attempt</ActionLink>
        <ActionButton onClick={() => startWith(retry, 'retry')} disabled={!current || retry.length === 0}>Retry incorrect and unanswered ({retry.length})</ActionButton>
        <ActionLink to="/cysa">Back to CySA+ Study</ActionLink>
      </div>
      {a.mode === 'retry' && <p className="mt-3 text-sm text-muted">Retry attempts are saved to history but do not count towards best scores.</p>}
      {pendingStart && (
        <ConfirmDialog title="Discard the unfinished attempt?" confirmLabel="Discard and start" danger onCancel={() => setPendingStart(null)}
          onConfirm={() => { const p = pendingStart; setPendingStart(null); startWith(p.ids, p.mode, true); }}>
          You have an unfinished attempt on this quiz. Starting this one replaces it and its answers will be lost.
        </ConfirmDialog>
      )}
    </Shell>
  );
}

/** The official objective or domain name for a breakdown row, if any. */
const rowName = (key: string, byDomain: boolean): string | undefined =>
  byDomain ? DOMAIN_NAMES[Number(key) as 1 | 2 | 3 | 4] : OBJECTIVE_NAMES[key];
const Stat = ({ label, value, wide }: { label: string; value: ReactNode; wide?: boolean }) => (
  <div className={`${wide ? 'col-span-2 sm:col-span-1 ' : ''}rounded-lg border border-line bg-panel2/50 p-2`}><dt className="text-xs text-muted">{label}</dt><dd className="font-mono text-lg">{value}</dd></div>
);
const actionCls = 'flex min-h-12 touch-manipulation items-center justify-center rounded-xl border border-line2 px-4 text-center text-base text-fg hover:bg-overlay/[.04]';
function ActionLink({ to, children, disabled }: { to: string; children: ReactNode; disabled?: boolean }) {
  if (disabled) return <span aria-disabled="true" className={`${actionCls} opacity-40`}>{children}</span>;
  return <Link to={to} className={actionCls}>{children}</Link>;
}
function ActionButton({ onClick, children, disabled }: { onClick: () => void; children: ReactNode; disabled?: boolean }) {
  return <button type="button" onClick={onClick} disabled={disabled} className={`${actionCls} disabled:opacity-40`}>{children}</button>;
}

// ---------------------------------------------------------------------------------------------------------------
// Review (read-only, revealed)

function Review({ set, attemptId }: { set: SetId; attemptId: string }) {
  const entry = useHistoryEntry(set, attemptId);
  const { data, error } = useSet(set);
  const byId = useQuestionMap(data);
  const { params } = useLocation();
  const onlyWrong = params.get('f') === 'incorrect';
  const [pos, setPos] = useState(0);
  const [grid, setGrid] = useQueryParam('grid');
  const top = useRef<HTMLDivElement>(null);
  const first = useRef(true);
  useEffect(() => {
    if (first.current) { first.current = false; return; }
    scrollToQuestion(top.current);
    top.current?.querySelector<HTMLElement>('h2')?.focus({ preventScroll: true });
  }, [pos]);

  const a = entry?.attempt;
  const ids = useMemo(() => (a ? (onlyWrong ? retryIds(a, byId) : a.questionIds) : []), [a, onlyWrong, byId]);
  useEffect(() => setPos(0), [onlyWrong]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (grid || e.altKey || e.ctrlKey || e.metaKey) return;
      if (e.key === 'ArrowLeft') setPos((p) => Math.max(0, p - 1));
      if (e.key === 'ArrowRight') setPos((p) => Math.min(ids.length - 1, p + 1));
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [ids.length, grid]);

  if (!entry || !a) return <Shell><Empty>That result is no longer saved. <Link to="/cysa" className="text-teal hover:underline">Back to CySA+ Study</Link></Empty></Shell>;
  if (error) return <Shell><LoadError message={error.message} /></Shell>;
  if (!data) return <Shell><Spinner label="Loading questions" /></Shell>;
  if (data.version !== a.version) return <Shell><Empty>The question data has changed since this attempt, so it cannot be reviewed.</Empty></Shell>;
  if (!ids.length) return <Shell><Empty>Nothing to review: every question was answered correctly. <Link to={`/cysa/${set}/results/${a.id}`} className="text-teal hover:underline">Back to results</Link></Empty></Shell>;

  const q = byId.get(ids[Math.min(pos, ids.length - 1)]);
  if (!q) return <Shell><Empty>This question is no longer in the data.</Empty></Shell>;
  const reviewAttempt: Attempt = { ...a, questionIds: ids, visited: Object.fromEntries(ids.map((i) => [i, true as const])) };
  const states = ids.map((id) => { const x = byId.get(id); return x ? questionState(reviewAttempt, x) : 'unvisited'; });
  const cc = counts(reviewAttempt, byId);

  return (
    <Shell>
      <h1 className="sr-only">Review: {data.title}</h1>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <Link to={`/cysa/${set}/results/${a.id}`} className="inline-flex min-h-10 items-center gap-1 text-sm text-teal hover:underline"><Icon name="arrow" size={14} className="rotate-180" /> Results</Link>
        <div role="group" aria-label="Filter" className="flex gap-1 rounded-xl border border-line2 p-1 text-sm">
          <Link to={`/cysa/${set}/review/${a.id}`} aria-current={!onlyWrong ? 'page' : undefined} className={`rounded-lg px-3 py-2 ${!onlyWrong ? 'bg-teal/15 text-teal' : 'text-muted'}`}>All</Link>
          <Link to={`/cysa/${set}/review/${a.id}?f=incorrect`} aria-current={onlyWrong ? 'page' : undefined} className={`rounded-lg px-3 py-2 ${onlyWrong ? 'bg-teal/15 text-teal' : 'text-muted'}`}>Incorrect only</Link>
        </div>
      </div>
      <div ref={top} className="scroll-mt-20 pb-28 lg:pb-0">
        <QuestionView q={q} position={pos} total={ids.length} setTitle={`Review · ${data.title}`} answer={a.answers[q.id]} pending={[]} review loadImage={imageUrl} />
      </div>
      <BottomBar>
        <BarButton onClick={() => setPos(pos - 1)} disabled={pos === 0} label="Previous question"><Icon name="arrow" size={18} className="rotate-180" /><span className="hidden sm:inline">Back</span></BarButton>
        <BarButton onClick={() => setGrid('1')} label="Question grid"><Icon name="grid" size={18} /><span className="hidden sm:inline">Grid</span></BarButton>
        {pos < ids.length - 1
          ? <BarButton primary onClick={() => setPos(pos + 1)}>Next <Icon name="arrow" size={18} /></BarButton>
          : <BarButton primary onClick={() => navigate(`/cysa/${set}/results/${a.id}`)}>Done</BarButton>}
      </BottomBar>
      {grid && <GridSheet states={states} current={pos} counts={cc} onClose={() => window.history.back()} onJump={(i) => { window.history.back(); setPos(i); }} />}
    </Shell>
  );
}
