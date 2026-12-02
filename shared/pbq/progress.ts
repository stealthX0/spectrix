/** Attempts, aggregates and concept weights. Replays are saved but never counted. */
import { parseCode } from './code';
import { isLevel } from './difficulty';
import { isMode } from './params';
import { isSeed } from './rng';
import { PBQ_KEYS } from './storeKeys';
import { isObj, readSlot, updateSlot, writeSlot, type KV, type Slot } from './storage';
import { DOMAINS, isTopic } from './topics';
import { CONCEPTS } from './concepts';

const CONCEPT_IDS = new Set(CONCEPTS.map((c) => c.id));
import type { DomainName, Level, Mode, TopicId } from './types';

export const ATTEMPT_CAP = 200;
export const LAST_SCORES = 20;

export interface TaskResult { id: string; topic: TopicId; domain: DomainName; concept: string; earned: number; points: number; correct: boolean; confidence?: 'sure' | 'unsure' }
export interface Attempt {
  id: string; at: number; mockId?: string; code: string; topic: TopicId | 'mixed'; templateIds: string[]; versions: number[]; seed: number;
  level: Level; mode: Mode; isReplay: boolean; earned: number; possible: number; pct: number; tasks: TaskResult[]; elapsedMs: number;
}
export interface Agg { count: number; sum: number; last: number[] }
export interface Aggregates { topics: Partial<Record<TopicId, Agg>>; domains: Partial<Record<DomainName, Agg>> }
export type ConceptWeights = Record<string, number>;

const str = (x: unknown, max = 200): string | null => (typeof x === 'string' && x.length <= max ? x : null);
const num = (x: unknown): number | null => (typeof x === 'number' && Number.isFinite(x) ? x : null);
const ID_RE = /^[A-Za-z0-9_-]{4,64}$/;

/** Whitelisted copy of a task result (anything unexpected rejects it). */
function cleanTask(x: unknown): TaskResult | null {
  if (!isObj(x)) return null;
  const id = str(x.id, 40); const concept = str(x.concept, 60); const earned = num(x.earned); const points = num(x.points);
  if (!id || !concept || earned === null || points === null || points < 0 || points > 100 || earned < 0 || earned > points + 1e-9 || !isTopic(x.topic) || !DOMAINS.includes(x.domain as DomainName) || typeof x.correct !== 'boolean') return null;
  const t: TaskResult = { id, topic: x.topic, domain: x.domain as DomainName, concept, earned, points, correct: x.correct };
  if (x.confidence === 'sure' || x.confidence === 'unsure') t.confidence = x.confidence;
  return t;
}

export function cleanAttempt(x: unknown): Attempt | null {
  if (!isObj(x)) return null;
  const id = str(x.id, 64); const code = str(x.code, 200); const at = num(x.at); const earned = num(x.earned); const possible = num(x.possible);
  const pct = num(x.pct); const elapsedMs = num(x.elapsedMs);
  if (!id || !ID_RE.test(id) || !code || !parseCode(code).ok || at === null || earned === null || possible === null || pct === null || elapsedMs === null) return null;
  if (possible < 0 || earned < 0 || earned > possible + 1e-9 || pct < 0 || pct > 1 + 1e-9 || elapsedMs < 0 || at < 0) return null;
  if (!(x.topic === 'mixed' || isTopic(x.topic)) || !isLevel(x.level) || !isMode(x.mode) || !isSeed(x.seed) || typeof x.isReplay !== 'boolean') return null;
  if (!Array.isArray(x.templateIds) || !Array.isArray(x.versions) || !Array.isArray(x.tasks) || x.tasks.length > 40) return null;
  const templateIds = x.templateIds.map((t) => str(t, 40)); const versions = x.versions.map(num);
  if (templateIds.some((t) => !t) || versions.some((v) => v === null)) return null;
  const tasks = x.tasks.map(cleanTask);
  if (tasks.some((t) => !t)) return null;
  const a: Attempt = {
    id, at, code, topic: x.topic as Attempt['topic'], templateIds: templateIds as string[], versions: versions as number[], seed: x.seed as number,
    level: x.level as Level, mode: x.mode as Mode, isReplay: x.isReplay, earned, possible, pct, tasks: tasks as TaskResult[], elapsedMs,
  };
  const mockId = str(x.mockId, 64);
  if (mockId && ID_RE.test(mockId)) a.mockId = mockId;
  return a;
}

function cleanAgg(x: unknown): Agg | null {
  if (!isObj(x)) return null;
  const count = num(x.count); const sum = num(x.sum);
  if (count === null || sum === null || !Array.isArray(x.last)) return null;
  const last = x.last.map(num).filter((n): n is number => n !== null).slice(-LAST_SCORES);
  return { count, sum, last };
}
export function cleanAggregates(x: unknown): Aggregates | null {
  if (!isObj(x) || !isObj(x.topics) || !isObj(x.domains)) return null;
  const out: Aggregates = { topics: {}, domains: {} };
  for (const [k, v] of Object.entries(x.topics)) { const a = cleanAgg(v); if (isTopic(k) && a) out.topics[k] = a; }
  for (const [k, v] of Object.entries(x.domains)) { const a = cleanAgg(v); if (DOMAINS.includes(k as DomainName) && a) out.domains[k as DomainName] = a; }
  return out;
}
export function cleanConcepts(x: unknown): ConceptWeights | null {
  if (!isObj(x)) return null;
  const out: ConceptWeights = Object.create(null);
  for (const [k, v] of Object.entries(x)) {
    if (CONCEPT_IDS.has(k) && typeof v === 'number' && v >= 0 && v <= 5) out[k] = v;
  }
  return { ...out };
}

export const ATTEMPTS: Slot<Attempt[]> = {
  key: PBQ_KEYS.progress, version: 1, empty: () => [],
  validate: (x) => (Array.isArray(x) ? x.map(cleanAttempt).filter((a): a is Attempt => !!a) : null),
};
export const AGGREGATES: Slot<Aggregates> = { key: PBQ_KEYS.aggregates, version: 1, empty: () => ({ topics: {}, domains: {} }), validate: cleanAggregates };
export const CONCEPT_SLOT: Slot<ConceptWeights> = { key: PBQ_KEYS.concepts, version: 1, empty: () => ({}), validate: cleanConcepts };

const bump = (a: Agg | undefined, score: number): Agg => ({ count: (a?.count ?? 0) + 1, sum: (a?.sum ?? 0) + score, last: [...(a?.last ?? []), score].slice(-LAST_SCORES) });

/** Per-topic and per-domain credit for one attempt: each task counts toward its own topic and domain. */
export function applyAggregates(aggs: Aggregates, a: Attempt): Aggregates {
  if (a.isReplay) return aggs;
  const out: Aggregates = { topics: { ...aggs.topics }, domains: { ...aggs.domains } };
  const by = <K extends string>(key: (t: TaskResult) => K) => {
    const m = new Map<K, { e: number; p: number }>();
    for (const t of a.tasks) { const k = key(t); const c = m.get(k) ?? { e: 0, p: 0 }; c.e += t.earned; c.p += t.points; m.set(k, c); }
    return m;
  };
  for (const [k, v] of by((t) => t.topic)) out.topics[k] = bump(out.topics[k], v.p ? v.e / v.p : 0);
  for (const [k, v] of by((t) => t.domain)) out.domains[k] = bump(out.domains[k], v.p ? v.e / v.p : 0);
  return out;
}

/** Concept weights: miss w = min(5, w + 1); correct w = w * 0.5, 0 below 0.1. Weak at w >= 1. */
export function applyConcepts(w: ConceptWeights, a: Attempt): ConceptWeights {
  if (a.isReplay) return w;
  const out = { ...w };
  for (const t of a.tasks) {
    const cur = out[t.concept] ?? 0;
    if (t.correct) { const n = cur * 0.5; out[t.concept] = n < 0.1 ? 0 : n; }
    else out[t.concept] = Math.min(5, cur + 1);
  }
  return out;
}
export const WEAK_AT = 1;
export const weakConcepts = (w: ConceptWeights, n = 5) =>
  Object.entries(w).filter(([, v]) => v >= WEAK_AT).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, n).map(([id, v]) => ({ id, weight: v }));

export interface SaveOutcome { saved: boolean; duplicate: boolean; trimmed: number; failed: boolean }

/**
 * Idempotent save: an attempt id already stored is ignored. Aggregates and concept weights change only for a new,
 * non-replay attempt. On a quota error the oldest attempts are trimmed and the write retried.
 */
export function saveAttempt(kv: KV, a: Attempt): SaveOutcome {
  const list = readSlot(kv, ATTEMPTS);
  if (list.some((x) => x.id === a.id)) return { saved: false, duplicate: true, trimmed: 0, failed: false };
  let next = [...list, a].sort((x, y) => x.at - y.at || (x.id < y.id ? -1 : 1));
  let trimmed = Math.max(0, next.length - ATTEMPT_CAP);
  next = next.slice(trimmed);
  let r = writeSlot(kv, ATTEMPTS, next);
  while (r === 'quota' && next.length > 1) {
    const drop = Math.max(1, Math.ceil(next.length / 10));
    next = next.slice(drop);
    trimmed += drop;
    r = writeSlot(kv, ATTEMPTS, next);
  }
  if (r !== 'ok') return { saved: false, duplicate: false, trimmed, failed: true };
  if (!a.isReplay) {
    updateSlot(kv, AGGREGATES, (g) => applyAggregates(g, a));
    updateSlot(kv, CONCEPT_SLOT, (w) => applyConcepts(w, a));
  }
  return { saved: true, duplicate: false, trimmed, failed: false };
}

export type Suggestion = { kind: 'up' | 'down'; level: Level } | null;

/** Two consecutive non-replay, non-mock attempts at the same level above 85% (up) or below 50% (down). */
export function adaptiveSuggestion(attempts: readonly Attempt[]): Suggestion {
  const real = attempts.filter((a) => !a.isReplay && a.mode !== 'mock').sort((a, b) => a.at - b.at);
  if (real.length < 2) return null;
  const [a, b] = real.slice(-2);
  if (a.level !== b.level) return null;
  if (a.pct > 0.85 && b.pct > 0.85 && b.level < 3) return { kind: 'up', level: (b.level + 1) as Level };
  if (a.pct < 0.5 && b.pct < 0.5 && b.level > 1) return { kind: 'down', level: (b.level - 1) as Level };
  return null;
}

/** Confidence analysis: confident but wrong (misconception) and unsure but right (shaky). Unmarked tasks excluded. */
export function confidenceBuckets(tasks: readonly TaskResult[]) {
  return {
    confidentWrong: tasks.filter((t) => t.confidence === 'sure' && !t.correct),
    unsureRight: tasks.filter((t) => t.confidence === 'unsure' && t.correct),
  };
}

/** Weakest topics by mean of recent scores (min 1 attempt). */
export function weakestTopics(aggs: Aggregates, n = 2): { topic: TopicId; mean: number }[] {
  return (Object.entries(aggs.topics) as [TopicId, Agg][])
    .filter(([, a]) => a.last.length)
    .map(([topic, a]) => ({ topic, mean: a.last.reduce((s, x) => s + x, 0) / a.last.length }))
    .sort((a, b) => a.mean - b.mean || (a.topic < b.topic ? -1 : 1))
    .slice(0, n);
}
