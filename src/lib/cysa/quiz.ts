import { CHOICE_KEYS, type ChoiceKey, type Question, type SetId } from './types';

/**
 * Pure CySA+ quiz logic: count options, sampling, per-question state, scoring, breakdowns, retry sets and best scores.
 * No DOM, no storage, no clock: callers pass `now` and a random source.
 */

/**
 * Indicative pass mark. CompTIA scores CySA+ (CS0-003) on a 100–900 scale with a passing score of 750, and scaled scores do
 * not map linearly to a percentage of questions answered correctly. 83% (750/900) is only a rough guide: check the current
 * passing score on CompTIA's website.
 */
export const PASS_THRESHOLD = 0.83;

export const FIXED_COUNTS = [50, 100, 200] as const;
export interface CountOption { count: number; label: string; all: boolean }

/** Fixed options strictly below the set's total, plus "All (N)". */
export function countOptions(total: number): CountOption[] {
  const out: CountOption[] = FIXED_COUNTS.filter((n) => n < total).map((n) => ({ count: n, label: String(n), all: false }));
  if (total > 0) out.push({ count: total, label: `All (${total})`, all: true });
  return out;
}

/** Deterministic PRNG for tests and reproducible shuffles. */
export function seededRandom(seed: number): () => number {
  let s = seed >>> 0 || 1;
  return () => {
    s ^= s << 13; s >>>= 0;
    s ^= s >>> 17;
    s ^= s << 5; s >>>= 0;
    return s / 0x100000000;
  };
}

/** Picks `count` ids: shuffled sample without duplicates, or the first `count` in source order. */
export function pickQuestions(ids: readonly string[], count: number, shuffle: boolean, random: () => number = Math.random): string[] {
  const n = Math.max(0, Math.min(count, ids.length));
  if (!shuffle) return ids.slice(0, n);
  const a = [...ids];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(random() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a.slice(0, n);
}

export type AttemptMode = 'full' | 'retry';

export interface Attempt {
  id: string;
  set: SetId;
  /** Data version of the set when the attempt started. */
  version: string;
  mode: AttemptMode;
  /** Question ids in the order they are asked. */
  questionIds: string[];
  /** Locked answers by question id. */
  answers: Record<string, ChoiceKey[]>;
  /** Question ids that have been shown. */
  visited: Record<string, true>;
  position: number;
  /** Active time in milliseconds (only while the page was visible). */
  activeMs: number;
  startedAt: number;
  finishedAt: number | null;
  shuffle: boolean;
  /** The count option chosen in setup ("All" is the set total); best scores are tracked per count. */
  countKey: number;
}

export function newAttempt(p: { set: SetId; version: string; questionIds: string[]; mode?: AttemptMode; shuffle: boolean; countKey: number; now: number; id?: string }): Attempt {
  return {
    id: p.id ?? `${p.now.toString(36)}-${Math.floor(Math.random() * 1e6).toString(36)}`,
    set: p.set,
    version: p.version,
    mode: p.mode ?? 'full',
    questionIds: [...p.questionIds],
    answers: {},
    visited: p.questionIds.length ? { [p.questionIds[0]]: true } : {},
    position: 0,
    activeMs: 0,
    startedAt: p.now,
    finishedAt: null,
    shuffle: p.shuffle,
    countKey: p.countKey,
  };
}

export const isMulti = (q: Pick<Question, 'correct'>) => q.correct.length > 1;

export function isCorrect(answer: readonly ChoiceKey[] | undefined, correct: readonly ChoiceKey[]): boolean {
  if (!answer || answer.length !== correct.length) return false;
  const a = new Set(answer);
  return correct.every((k) => a.has(k));
}

export type QState = 'unvisited' | 'skipped' | 'correct' | 'incorrect';

export function questionState(attempt: Attempt, q: Pick<Question, 'id' | 'correct'>): QState {
  const a = attempt.answers[q.id];
  if (a && a.length) return isCorrect(a, q.correct) ? 'correct' : 'incorrect';
  return attempt.visited[q.id] ? 'skipped' : 'unvisited';
}

/** Answers a question. Answers lock: a second answer to the same question is ignored. Keys outside A–D are rejected. */
export function answer(attempt: Attempt, qid: string, keys: ChoiceKey[]): Attempt {
  if (attempt.finishedAt !== null || attempt.answers[qid]?.length || !attempt.questionIds.includes(qid)) return attempt;
  const clean = [...new Set(keys.filter((k) => CHOICE_KEYS.includes(k)))].sort() as ChoiceKey[];
  if (!clean.length) return attempt;
  return { ...attempt, answers: { ...attempt.answers, [qid]: clean }, visited: { ...attempt.visited, [qid]: true } };
}

/** Moves to a position (clamped) and marks that question as shown. */
export function goTo(attempt: Attempt, position: number): Attempt {
  const p = Math.max(0, Math.min(position, attempt.questionIds.length - 1));
  const id = attempt.questionIds[p];
  return { ...attempt, position: p, visited: id ? { ...attempt.visited, [id]: true } : attempt.visited };
}

export function addActiveTime(attempt: Attempt, ms: number): Attempt {
  if (!(ms > 0) || attempt.finishedAt !== null) return attempt;
  return { ...attempt, activeMs: attempt.activeMs + Math.min(ms, 10 * 60_000) };
}

export function finish(attempt: Attempt, now: number): Attempt {
  return attempt.finishedAt !== null ? attempt : { ...attempt, finishedAt: now };
}

export interface Counts { total: number; correct: number; incorrect: number; skipped: number; unvisited: number; unanswered: number; answered: number }

export function counts(attempt: Attempt, byId: ReadonlyMap<string, Pick<Question, 'id' | 'correct'>>): Counts {
  const c: Counts = { total: attempt.questionIds.length, correct: 0, incorrect: 0, skipped: 0, unvisited: 0, unanswered: 0, answered: 0 };
  for (const id of attempt.questionIds) {
    const q = byId.get(id);
    const s = q ? questionState(attempt, q) : 'unvisited';
    c[s]++;
  }
  c.unanswered = c.skipped + c.unvisited;
  c.answered = c.correct + c.incorrect;
  return c;
}

/** Score = correct ÷ total questions in the attempt. Unanswered count as incorrect; multi-select is all-or-nothing. */
export function scorePct(c: Pick<Counts, 'correct' | 'total'>): number {
  return c.total ? c.correct / c.total : 0;
}

export const passed = (pct: number) => pct >= PASS_THRESHOLD;

export interface BreakdownRow { key: string; label: string; total: number; correct: number }

/** Per-objective (domain quizzes) or per-domain (practice tests) results, with an honest "Untagged" bucket. */
export function breakdown(attempt: Attempt, byId: ReadonlyMap<string, Question>, by: 'objective' | 'domain'): BreakdownRow[] {
  const rows = new Map<string, BreakdownRow>();
  for (const id of attempt.questionIds) {
    const q = byId.get(id);
    if (!q) continue;
    const raw = by === 'objective' ? q.objective : q.domain === null ? null : String(q.domain);
    const key = raw ?? 'untagged';
    const label = raw === null ? 'Untagged' : by === 'objective' ? `Objective ${raw}` : `Domain ${raw}`;
    const r = rows.get(key) ?? { key, label, total: 0, correct: 0 };
    r.total++;
    if (isCorrect(attempt.answers[id], q.correct)) r.correct++;
    rows.set(key, r);
  }
  return [...rows.values()].sort((a, b) => (a.key === 'untagged' ? 1 : b.key === 'untagged' ? -1 : a.key.localeCompare(b.key, undefined, { numeric: true })));
}

/** Question ids answered incorrectly or left unanswered, in the attempt's order. */
export function retryIds(attempt: Attempt, byId: ReadonlyMap<string, Pick<Question, 'id' | 'correct'>>): string[] {
  return attempt.questionIds.filter((id) => {
    const q = byId.get(id);
    return !q || !isCorrect(attempt.answers[id], q.correct);
  });
}

/** A finished attempt as kept in history (answers kept so it can be reviewed and retaken). */
export interface HistoryEntry {
  attempt: Attempt;
  correct: number;
  total: number;
  pct: number;
}

export function toHistory(attempt: Attempt, byId: ReadonlyMap<string, Pick<Question, 'id' | 'correct'>>): HistoryEntry {
  const c = counts(attempt, byId);
  return { attempt, correct: c.correct, total: c.total, pct: scorePct(c) };
}

/** Best score per count option, from full attempts only ("retry incorrect" attempts are excluded). */
export function bestScores(history: readonly HistoryEntry[]): Map<number, HistoryEntry> {
  const best = new Map<number, HistoryEntry>();
  for (const h of history) {
    if (h.attempt.mode !== 'full' || h.attempt.finishedAt === null) continue;
    const cur = best.get(h.attempt.countKey);
    if (!cur || h.pct > cur.pct || (h.pct === cur.pct && (h.attempt.finishedAt ?? 0) > (cur.attempt.finishedAt ?? 0))) best.set(h.attempt.countKey, h);
  }
  return best;
}

export function lastAttempt(history: readonly HistoryEntry[]): HistoryEntry | null {
  let last: HistoryEntry | null = null;
  for (const h of history) if (!last || (h.attempt.finishedAt ?? 0) > (last.attempt.finishedAt ?? 0)) last = h;
  return last;
}

export function formatDuration(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  return h ? `${h}h ${String(m).padStart(2, '0')}m` : `${m}m ${String(sec).padStart(2, '0')}s`;
}
