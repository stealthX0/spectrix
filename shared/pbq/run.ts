/**
 * A "run" is the sequence the candidate works through: one PBQ (practice/exam) or 3-5 PBQs (mock, shared mockId).
 * Pure reducer + draft persistence (single slot, 24 h expiry, version check).
 */
import { parseCode } from './code';
import { isLevel } from './difficulty';
import { isMode } from './params';
import { initPbqState, pbqReducer, type PbqAction, type PbqState } from './state';
import { PBQ_KEYS } from './storeKeys';
import { isObj, readSlot, writeSlot, type KV, type SetResult, type Slot } from './storage';
import type { Level, Mode } from './types';

export const DRAFT_TTL = 24 * 3600_000;
export const MOCK_SIZE: [number, number] = [3, 5];

export interface RunItem { code: string; topic: string; isReplay: boolean; fromEntered: boolean }
export interface RunState {
  runId: string;
  mode: Mode;
  level: Level;
  items: RunItem[];
  states: PbqState[];
  /** Silent time per item: total and per task (ms). */
  times: { total: number; perTask: Record<string, number> }[];
  index: number;
  phase: 'answering' | 'review' | 'done';
}

export type RunAction =
  | { type: 'pbq'; action: PbqAction }
  | { type: 'item'; index: number }
  | { type: 'review' }
  | { type: 'back-to-answering' }
  | { type: 'submit-all' }
  | { type: 'time'; index: number; total: number; perTask: Record<string, number> };

export function newRun(runId: string, mode: Mode, level: Level, items: RunItem[], attemptIds: string[]): RunState {
  return {
    runId, mode, level, items,
    states: items.map((it, i) => initPbqState(it.code, mode === 'mock' ? 'exam' : mode, attemptIds[i])),
    times: items.map(() => ({ total: 0, perTask: {} })),
    index: 0, phase: 'answering',
  };
}

export function runReducer(s: RunState, a: RunAction): RunState {
  switch (a.type) {
    case 'pbq': {
      if (s.phase === 'done' && a.action.type !== 'mark' && a.action.type !== 'scratch' && a.action.type !== 'goto') return s;
      const states = s.states.slice();
      states[s.index] = pbqReducer(states[s.index], a.action);
      return { ...s, states };
    }
    case 'item': return s.phase === 'review' || s.phase === 'answering' || s.phase === 'done' ? { ...s, index: Math.max(0, Math.min(s.items.length - 1, a.index)), phase: s.phase === 'review' ? 'answering' : s.phase } : s;
    case 'review': return s.phase === 'answering' ? { ...s, phase: 'review' } : s;
    case 'back-to-answering': return s.phase === 'review' ? { ...s, phase: 'answering' } : s;
    case 'submit-all': {
      if (s.phase === 'done') return s;
      return { ...s, phase: 'done', states: s.states.map((st) => pbqReducer(st, { type: 'submit' })) };
    }
    case 'time': {
      const times = s.times.slice();
      times[a.index] = { total: a.total, perTask: { ...a.perTask } };
      return { ...s, times };
    }
  }
}

/* ---------- draft persistence ---------- */

export interface Draft { savedAt: number; versions: Record<string, number>; run: RunState }

function cleanPbqState(x: unknown): PbqState | null {
  if (!isObj(x) || typeof x.code !== 'string' || !isMode(x.mode) || typeof x.attemptId !== 'string') return null;
  const rec = (v: unknown) => (isObj(v) ? v : {});
  const answers: PbqState['answers'] = {};
  for (const [k, v] of Object.entries(rec(x.answers))) {
    if (!isObj(v)) continue;
    if (Array.isArray(v.ids)) answers[k] = { ids: v.ids.filter((i): i is string => typeof i === 'string').slice(0, 30) };
    else if (typeof v.text === 'string') answers[k] = { text: v.text.slice(0, 200) };
    else if (isObj(v.rows)) answers[k] = { rows: Object.fromEntries(Object.entries(v.rows).filter(([, r]) => typeof r === 'string').slice(0, 30)) as Record<string, string> };
  }
  const hints: Record<string, number> = {};
  for (const [k, v] of Object.entries(rec(x.hints))) if (typeof v === 'number' && v >= 0 && v <= 2) hints[k] = v;
  const confidence: PbqState['confidence'] = {};
  for (const [k, v] of Object.entries(rec(x.confidence))) if (v === 'sure' || v === 'unsure') confidence[k] = v;
  const marks: Record<string, number[]> = {};
  for (const [k, v] of Object.entries(rec(x.marks))) if (Array.isArray(v)) marks[k] = v.filter((n): n is number => Number.isInteger(n)).slice(0, 60);
  return {
    code: x.code, mode: x.mode, attemptId: x.attemptId, answers, hints, confidence, marks,
    flags: Array.isArray(x.flags) ? x.flags.filter((f): f is string => typeof f === 'string') : [],
    scratch: typeof x.scratch === 'string' ? x.scratch.slice(0, 5000) : '',
    active: typeof x.active === 'number' && x.active >= 0 ? Math.floor(x.active) : 0,
    submitted: x.submitted === true,
  };
}

export function cleanDraft(x: unknown): Draft | null {
  if (!isObj(x) || typeof x.savedAt !== 'number' || !isObj(x.versions) || !isObj(x.run)) return null;
  const r = x.run;
  if (typeof r.runId !== 'string' || !isMode(r.mode) || !isLevel(r.level) || !Array.isArray(r.items) || !Array.isArray(r.states)) return null;
  if (r.items.length < 1 || r.items.length > MOCK_SIZE[1] || r.items.length !== r.states.length) return null;
  const items: RunItem[] = [];
  for (const it of r.items) {
    if (!isObj(it) || typeof it.code !== 'string' || !parseCode(it.code).ok || typeof it.topic !== 'string') return null;
    items.push({ code: it.code, topic: it.topic, isReplay: it.isReplay === true, fromEntered: it.fromEntered === true });
  }
  const states = r.states.map(cleanPbqState);
  if (states.some((s) => !s)) return null;
  const times = items.map((_, i) => {
    const t = Array.isArray(r.times) && isObj(r.times[i]) ? r.times[i] as Record<string, unknown> : {};
    const perTask: Record<string, number> = {};
    for (const [k, v] of Object.entries(isObj(t.perTask) ? t.perTask : {})) if (typeof v === 'number' && v >= 0) perTask[k] = v;
    return { total: typeof t.total === 'number' && t.total >= 0 ? t.total : 0, perTask };
  });
  const versions: Record<string, number> = {};
  for (const [k, v] of Object.entries(x.versions)) if (typeof v === 'number') versions[k] = v;
  const phase = r.phase === 'review' || r.phase === 'done' ? r.phase : 'answering';
  return {
    savedAt: x.savedAt, versions,
    run: { runId: r.runId, mode: r.mode, level: r.level, items, states: states as PbqState[], times, phase, index: typeof r.index === 'number' ? Math.max(0, Math.min(items.length - 1, Math.floor(r.index))) : 0 },
  };
}

export const DRAFT: Slot<Draft | null> = { key: PBQ_KEYS.draft, version: 1, empty: () => null, validate: cleanDraft };

export function saveDraft(kv: KV, run: RunState, versions: Record<string, number>, now: number): SetResult {
  return writeSlot(kv, DRAFT, { savedAt: now, versions, run });
}
export const clearDraft = (kv: KV) => kv.remove(PBQ_KEYS.draft);

export type DraftLoad = { kind: 'none' } | { kind: 'ok'; draft: Draft } | { kind: 'discarded'; reason: string };

/** Loads the resume slot. Expired or version-mismatched drafts are discarded with a reason (never restored as a different PBQ). */
export function loadDraft(kv: KV, now: number, currentVersion: (templateId: string) => number | undefined): DraftLoad {
  const d = readSlot(kv, DRAFT);
  if (!d) return { kind: 'none' };
  if (d.run.phase === 'done') { clearDraft(kv); return { kind: 'none' }; }
  if (now - d.savedAt > DRAFT_TTL || d.savedAt > now + 60_000) { clearDraft(kv); return { kind: 'discarded', reason: 'Your unfinished PBQ was more than 24 hours old, so it was discarded.' }; }
  for (const it of d.run.items) {
    const p = parseCode(it.code);
    if (!p.ok) { clearDraft(kv); return { kind: 'discarded', reason: 'Your unfinished PBQ could not be read, so it was discarded.' }; }
    for (const t of p.code.templates) {
      if (currentVersion(t.id) !== t.version) {
        clearDraft(kv);
        return { kind: 'discarded', reason: `Your unfinished PBQ used version ${t.version} of the "${t.id}" template, which has changed since. It was discarded so a different question is not shown in its place.` };
      }
    }
  }
  return { kind: 'ok', draft: d };
}
