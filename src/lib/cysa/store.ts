import { CHOICE_KEYS, SET_IDS, type ChoiceKey, type SetId } from './types';
import type { Attempt, HistoryEntry } from './quiz';

/**
 * CySA+ progress in localStorage only (no account, no server). Keys:
 *   spectrix.cysa.attempt.<set>   the in-progress attempt
 *   spectrix.cysa.history.<set>   the last 20 finished attempts
 * Every read is validated; anything malformed is dropped instead of crashing the page.
 */
export const KEY_PREFIX = 'spectrix.cysa.';
export const HISTORY_MAX = 20;
export const attemptKey = (set: SetId) => `${KEY_PREFIX}attempt.${set}`;
export const historyKey = (set: SetId) => `${KEY_PREFIX}history.${set}`;

export interface RawStore {
  get(key: string): string | null;
  /** Returns false when the value could not be stored (storage blocked or full). */
  set(key: string, value: string): boolean;
  remove(key: string): void;
  keys(): string[];
}

/** window.localStorage behind try/catch (private mode, blocked storage and quota errors never throw). */
export const localStore: RawStore = {
  get: (k) => { try { return window.localStorage.getItem(k); } catch { return null; } },
  set: (k, v) => { try { window.localStorage.setItem(k, v); return true; } catch { return false; } },
  remove: (k) => { try { window.localStorage.removeItem(k); } catch { /* ignore */ } },
  keys: () => {
    try {
      const out: string[] = [];
      for (let i = 0; i < window.localStorage.length; i++) { const k = window.localStorage.key(i); if (k) out.push(k); }
      return out;
    } catch { return []; }
  },
};

export function memoryStore(init: Record<string, string> = {}): RawStore & { data: Record<string, string> } {
  const data = { ...init };
  return {
    data,
    get: (k) => (k in data ? data[k] : null),
    set: (k, v) => { data[k] = v; return true; },
    remove: (k) => { delete data[k]; },
    keys: () => Object.keys(data),
  };
}

/**
 * A store that falls back to memory for any write the primary store refuses (blocked storage, private mode, quota full),
 * so a quiz still works for the life of the tab. `degraded()` tells the UI that progress is not being kept.
 */
export function fallbackStore(primary: RawStore): RawStore & { degraded: () => boolean } {
  const mem = memoryStore();
  let failed = false;
  return {
    degraded: () => failed,
    get: (k) => (k in mem.data ? mem.data[k] : primary.get(k)),
    set: (k, v) => {
      if (primary.set(k, v)) { mem.remove(k); return true; }
      failed = true;
      mem.set(k, v);
      return false;
    },
    remove: (k) => { mem.remove(k); primary.remove(k); },
    keys: () => [...new Set([...primary.keys(), ...mem.keys()])],
  };
}

/** The store the app uses: localStorage, with a per-tab memory fallback. */
export const browserStore = fallbackStore(localStore);

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const isKeyList = (v: unknown): v is ChoiceKey[] => Array.isArray(v) && v.length > 0 && v.every((k) => CHOICE_KEYS.includes(k as ChoiceKey));
const isNum = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v);

/** Returns a well-formed attempt or null. */
export function validAttempt(v: unknown, set?: SetId): Attempt | null {
  if (!isObj(v)) return null;
  const a = v as Partial<Attempt>;
  if (typeof a.id !== 'string' || !SET_IDS.includes(a.set as SetId) || (set && a.set !== set)) return null;
  if (typeof a.version !== 'string' || (a.mode !== 'full' && a.mode !== 'retry')) return null;
  if (!Array.isArray(a.questionIds) || !a.questionIds.length || !a.questionIds.every((x) => typeof x === 'string')) return null;
  if (new Set(a.questionIds).size !== a.questionIds.length) return null;
  if (!isObj(a.answers) || !Object.entries(a.answers).every(([k, x]) => a.questionIds!.includes(k) && isKeyList(x))) return null;
  if (!isObj(a.visited)) return null;
  if (!isNum(a.position) || a.position < 0 || a.position >= a.questionIds.length) return null;
  if (!isNum(a.activeMs) || a.activeMs < 0 || !isNum(a.startedAt) || !(a.finishedAt === null || isNum(a.finishedAt))) return null;
  if (typeof a.shuffle !== 'boolean' || !isNum(a.countKey)) return null;
  return a as Attempt;
}

function parse(raw: string | null): unknown {
  if (raw === null) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

export type LoadedAttempt =
  | { status: 'none' }
  | { status: 'ok'; attempt: Attempt }
  /** The set's data changed since the attempt started; it has been discarded. */
  | { status: 'stale' }
  /** Stored data was unreadable; it has been discarded. */
  | { status: 'corrupt' };

/** Loads the in-progress attempt for a set, discarding it if the data version changed or it is malformed. */
export function loadAttempt(store: RawStore, set: SetId, currentVersion: string | null): LoadedAttempt {
  const raw = store.get(attemptKey(set));
  if (raw === null) return { status: 'none' };
  const a = validAttempt(parse(raw), set);
  if (!a || a.finishedAt !== null) { store.remove(attemptKey(set)); return { status: a ? 'none' : 'corrupt' }; }
  if (currentVersion !== null && a.version !== currentVersion) { store.remove(attemptKey(set)); return { status: 'stale' }; }
  return { status: 'ok', attempt: a };
}

/** Reads the in-progress attempt without discarding anything (for the landing page's Resume button). */
export function peekAttempt(store: RawStore, set: SetId): Attempt | null {
  const a = validAttempt(parse(store.get(attemptKey(set))), set);
  return a && a.finishedAt === null ? a : null;
}

export const saveAttempt = (store: RawStore, a: Attempt) => store.set(attemptKey(a.set), JSON.stringify(a));
export const clearAttempt = (store: RawStore, set: SetId) => store.remove(attemptKey(set));

function validHistory(v: unknown, set: SetId): HistoryEntry | null {
  if (!isObj(v)) return null;
  const a = validAttempt(v.attempt, set);
  if (!a || a.finishedAt === null || !isNum(v.correct) || !isNum(v.total) || !isNum(v.pct)) return null;
  if (v.total !== a.questionIds.length || v.correct < 0 || v.correct > v.total || v.pct < 0 || v.pct > 1) return null;
  return { attempt: a, correct: v.correct, total: v.total, pct: v.pct };
}

/** Finished attempts for a set, newest first; malformed entries are skipped. Kept readable after the data changes. */
export function loadHistory(store: RawStore, set: SetId): HistoryEntry[] {
  const v = parse(store.get(historyKey(set)));
  if (!Array.isArray(v)) return [];
  return v.map((x) => validHistory(x, set)).filter((x): x is HistoryEntry => x !== null)
    .sort((a, b) => (b.attempt.finishedAt ?? 0) - (a.attempt.finishedAt ?? 0));
}

/** Adds a finished attempt to history (newest first, at most HISTORY_MAX) and clears the in-progress slot. */
export function recordFinished(store: RawStore, entry: HistoryEntry): HistoryEntry[] {
  const set = entry.attempt.set;
  const list = [entry, ...loadHistory(store, set).filter((h) => h.attempt.id !== entry.attempt.id)].slice(0, HISTORY_MAX);
  store.set(historyKey(set), JSON.stringify(list));
  clearAttempt(store, set);
  return list;
}

export function findHistory(store: RawStore, set: SetId, attemptId: string): HistoryEntry | null {
  return loadHistory(store, set).find((h) => h.attempt.id === attemptId) ?? null;
}

/** Removes every CySA+ key (and nothing else). */
export function clearAllProgress(store: RawStore): number {
  const keys = store.keys().filter((k) => k.startsWith(KEY_PREFIX));
  for (const k of keys) store.remove(k);
  return keys.length;
}
