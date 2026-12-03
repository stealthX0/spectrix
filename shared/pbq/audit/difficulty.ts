/**
 * Difficulty audit (review 3, phase 0): measurable signs that a PBQ is easier than it should be.
 *
 * 1. Cross-task leaks: one task's prompt or options reveal another task's answer, so browsing ahead answers task 1.
 * 2. Blind heuristics: test-taking tricks that pick an answer from the wording of the choices (and at most a surface
 *    look at the exhibits) without analysing anything. A good PBQ keeps every such trick near chance.
 * 3. Structure: exhibits per PBQ, log length, how much of each exhibit is signal, tasks that need two exhibits, and
 *    tasks that need the reference exhibit (inventory, approved tooling, allow-lists ...).
 *
 * Pure: no DOM, no clock. Tie-breaks use a fixed seed, so a report is reproducible.
 */
import { createRng, hash32 } from '../rng';
import { taskFraction } from '../scoring';
import type { Artifact, GeneratedPbq, Task } from '../types';
import { factsIn, present, type Fact } from './consistency';

/* ------------------------------------------------------------------------------------------------------------------ */
/* Cross-task leaks                                                                                                   */
/* ------------------------------------------------------------------------------------------------------------------ */

const factKey = (f: Fact) => `${f.kind}:${f.value.toLowerCase()}`;
const uniqFacts = (fs: Fact[]) => [...new Map(fs.map((f) => [factKey(f), f])).values()];

/** Facts that tell the key apart from the distractors: in a keyed option and in no unkeyed option of the same task. */
export function distinguishingFacts(t: Task): Fact[] {
  if (t.type === 'terminal') {
    const text = (t.key.text ?? '').trim();
    // A typed count or value: a bare small number ("3") is too common in prose to count as a leak.
    if (!text || /^\d$/.test(text)) return [];
    const fs = factsIn(text);
    return fs.length ? fs : [{ kind: 'id', value: text }];
  }
  if (t.type !== 'single' && t.type !== 'multi' && t.type !== 'hotspot') return [];
  const keyed = new Set(t.key.ids ?? []);
  const inKeyed = uniqFacts(t.options.filter((o) => keyed.has(o.id)).flatMap((o) => factsIn(o.text)));
  const unkeyed = new Set(t.options.filter((o) => !keyed.has(o.id)).flatMap((o) => factsIn(o.text)).map(factKey));
  return inKeyed.filter((f) => !unkeyed.has(factKey(f)));
}

/** Facts that only distractors of the task carry (the values a fair later mention would sit beside). */
function distractorFacts(t: Task): Fact[] {
  if (t.type !== 'single' && t.type !== 'multi' && t.type !== 'hotspot') return [];
  const keyed = new Set(t.key.ids ?? []);
  const inKeyed = new Set(t.options.filter((o) => keyed.has(o.id)).flatMap((o) => factsIn(o.text)).map(factKey));
  return uniqFacts(t.options.filter((o) => !keyed.has(o.id)).flatMap((o) => factsIn(o.text))).filter((f) => !inKeyed.has(factKey(f)));
}

/** Whole-option phrases worth checking verbatim (long, specific prose keys such as "Password spraying across ..."). */
function keyPhrases(t: Task): string[] {
  if (t.type !== 'single' && t.type !== 'multi') return [];
  const keyed = new Set(t.key.ids ?? []);
  return t.options.filter((o) => keyed.has(o.id) && o.text.length >= 18 && !factsIn(o.text).length).map((o) => o.text.toLowerCase());
}

const has = (f: Fact, text: string) => (f.kind === 'id' && /^\d+$/.test(f.value)
  ? new RegExp(`(?<![\\w.:/-])${f.value}(?![\\w:/-]|\\.\\d)`).test(text)
  : present(f, text));

/**
 * Leaks between tasks of one segment (every pair, since a PBQ shows a seeded sample of the tasks a template builds).
 * Task j leaks task i's answer when it names a value that only task i's key carries and names none of task i's
 * distractor values beside it (listing every candidate, as a "classify each source" table does, is fair):
 *  - in j's prompt, or
 *  - in j's options or row labels (only when task i has distractor values, i.e. it asks to pick a value; times and
 *    ports are left out here, since a timeline or port list in a later task's choices is ordinary).
 * Long prose keys are checked verbatim in j's prompt the same way. A later task may still refer to an earlier finding,
 * but neutrally ("the account you identified in Task 1").
 */
export function crossTaskLeakProblems(tasks: readonly Task[]): string[] {
  const p: string[] = [];
  for (const ti of tasks) {
    const dist = distinguishingFacts(ti);
    const phrases = keyPhrases(ti);
    if (!dist.length && !phrases.length) continue;
    const decoys = distractorFacts(ti);
    const keyed = new Set(ti.key.ids ?? []);
    const decoyPhrases = ti.options.filter((o) => !keyed.has(o.id) && o.text.length >= 18).map((o) => o.text.toLowerCase());
    for (const tj of tasks) {
      if (tj === ti) continue;
      const stem = [tj.prompt, tj.answerHint ?? ''].join('\n');
      const opts = [...tj.options.map((o) => o.text), ...(tj.rows ?? []).map((r) => r.label)].join('\n');
      const stemDecoy = decoys.some((f) => has(f, stem));
      const anyDecoy = stemDecoy || decoys.some((f) => has(f, opts));
      for (const f of dist) {
        if (has(f, stem) && !stemDecoy) p.push(`leak: task ${tj.id} prompt names "${f.value}", the answer to task ${ti.id}`);
        else if (decoys.length && f.kind !== 'time' && f.kind !== 'port' && has(f, opts) && !anyDecoy) p.push(`leak: task ${tj.id} options name "${f.value}" (the answer to task ${ti.id}) and none of ${ti.id}'s distractors`);
      }
      const low = stem.toLowerCase();
      for (const ph of phrases) if (low.includes(ph) && !decoyPhrases.some((d) => low.includes(d))) p.push(`leak: task ${tj.id} prompt quotes the answer to task ${ti.id} ("${ph.slice(0, 50)}")`);
    }
  }
  return [...new Set(p)];
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Blind heuristics                                                                                                   */
/* ------------------------------------------------------------------------------------------------------------------ */

export type Heuristic = 'random' | 'frequency' | 'present' | 'longest' | 'odd-format' | 'prompt-overlap' | 'cross-task' | 'exhibit-order' | 'label-overlap';
export const HEURISTICS: readonly Heuristic[] = ['random', 'frequency', 'present', 'longest', 'odd-format', 'prompt-overlap', 'cross-task', 'exhibit-order', 'label-overlap'];

const WORD = /[a-z][a-z0-9_-]{3,}/g;
const STOP = new Set(['which', 'what', 'with', 'from', 'that', 'this', 'these', 'those', 'than', 'then', 'there', 'their', 'have', 'into', 'only', 'each', 'most', 'best', 'first', 'should', 'would', 'could', 'does', 'based', 'exhibit', 'select', 'the', 'and', 'for', 'are', 'was', 'were', 'been', 'after', 'before', 'about', 'when', 'where', 'over', 'under']);
const words = (s: string) => new Set([...s.toLowerCase().matchAll(WORD)].map((m) => m[0]).filter((w) => !STOP.has(w)));
const shape = (s: string) => s.replace(/[A-Za-z]+/g, 'a').replace(/\d+/g, '9').replace(/\s+/g, ' ');

function count(f: Fact, text: string): number {
  if (f.kind === 'domain') return text.toLowerCase().split(f.value.toLowerCase()).length - 1;
  const esc = f.value.replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&');
  return (text.match(new RegExp(`(?<![\\w.-])${esc}(?![\\w-]|\\.\\d)`, 'g')) ?? []).length;
}

interface Ctx { exhibits: string; others: (t: Task) => string }

/** Score per option (higher = the heuristic picks it first). undefined: the heuristic has no opinion (random). */
function optionScores(h: Heuristic, t: Task, c: Ctx): number[] | undefined {
  const texts = t.options.map((o) => o.text);
  switch (h) {
    case 'frequency': return texts.map((x) => factsIn(x).reduce((s, f) => s + count(f, c.exhibits), 0) + (c.exhibits.includes(x) ? 1 : 0));
    case 'present': return texts.map((x) => (c.exhibits.includes(x) || factsIn(x).some((f) => present(f, c.exhibits)) ? 1 : 0));
    case 'longest': return texts.map((x) => x.length);
    case 'odd-format': {
      const sh = texts.map(shape);
      return sh.map((s) => (sh.filter((x) => x === s).length === 1 && new Set(sh).size === 2 ? 1 : 0));
    }
    case 'prompt-overlap': { const pw = words(t.prompt); return texts.map((x) => [...words(x)].filter((w) => pw.has(w)).length); }
    case 'cross-task': { const o = c.others(t); return texts.map((x) => factsIn(x).reduce((s, f) => s + count(f, o), 0)); }
    case 'exhibit-order': {
      return texts.map((x) => {
        const fs = factsIn(x);
        const pos = fs.map((f) => c.exhibits.indexOf(f.value)).filter((i) => i >= 0);
        const direct = c.exhibits.indexOf(x);
        const all = direct >= 0 ? [direct, ...pos] : pos;
        return all.length ? -Math.min(...all) : Number.NEGATIVE_INFINITY;
      });
    }
    default: return undefined;
  }
}

const TRIALS = 64;

/** Expected fraction a heuristic earns on one task (ties broken at random, averaged over fixed-seed trials). */
export function heuristicFraction(h: Heuristic, t: Task, c: Ctx): number {
  if (t.type === 'terminal') return 0;
  const rng = createRng(hash32(`${h}|${t.id}|${t.prompt}`));
  const jitter = () => rng.next() * 1e-6;
  let sum = 0;
  if (t.type === 'dropdown' || t.type === 'match') {
    const rows = t.rows ?? [];
    for (let k = 0; k < TRIALS; k++) {
      const ans: Record<string, string> = {};
      for (const r of rows) {
        const lw = words(r.label);
        const sc = t.options.map((o) => (h === 'label-overlap' ? [...words(o.text)].filter((w) => lw.has(w)).length : 0) + jitter());
        ans[r.id] = t.options[sc.indexOf(Math.max(...sc))].id;
      }
      sum += taskFraction(t, { rows: ans });
    }
    return sum / TRIALS;
  }
  const base = optionScores(h === 'label-overlap' ? 'random' : h, t, c);
  if (t.type === 'order') {
    if (h !== 'exhibit-order' && h !== 'random') return heuristicFraction('random', t, c);
    for (let k = 0; k < TRIALS; k++) {
      const sc = t.options.map((_, i) => -(base?.[i] ?? 0) + jitter());
      const ids = t.options.map((o, i) => ({ id: o.id, s: sc[i] })).sort((a, b) => a.s - b.s).map((x) => x.id);
      sum += taskFraction(t, { ids });
    }
    return sum / TRIALS;
  }
  const n = t.type === 'single' ? 1 : t.selectCount ?? Math.max(1, Math.round(t.options.length / 2));
  for (let k = 0; k < TRIALS; k++) {
    const sc = t.options.map((_, i) => (base?.[i] ?? 0) + jitter());
    const ids = t.options.map((o, i) => ({ id: o.id, s: sc[i] })).sort((a, b) => b.s - a.s).slice(0, n).map((x) => x.id);
    sum += taskFraction(t, { ids });
  }
  return sum / TRIALS;
}

export interface BlindResult {
  /** Points-weighted fraction each heuristic earns on the whole PBQ. */
  byHeuristic: Record<Heuristic, number>;
  /** The single best heuristic on this PBQ. */
  best: { heuristic: Heuristic; score: number };
  /** Upper bound: the best heuristic chosen per task (an oracle no test-taker has). */
  oracle: number;
}

export function blindScores(pbq: GeneratedPbq): BlindResult {
  const exhibits = pbq.artifacts.flatMap((a: Artifact) => [a.title, ...a.lines]).join('\n');
  const textOf = (t: Task) => [t.prompt, ...t.options.map((o) => o.text), ...(t.rows ?? []).map((r) => r.label)].join('\n');
  const others = (t: Task) => pbq.tasks.filter((x) => x !== t).map(textOf).join('\n');
  const c: Ctx = { exhibits, others };
  const possible = pbq.tasks.reduce((s, t) => s + t.points, 0) || 1;
  const per = pbq.tasks.map((t) => Object.fromEntries(HEURISTICS.map((h) => [h, heuristicFraction(h, t, c) * t.points])) as Record<Heuristic, number>);
  const byHeuristic = Object.fromEntries(HEURISTICS.map((h) => [h, per.reduce((s, x) => s + x[h], 0) / possible])) as Record<Heuristic, number>;
  const best = HEURISTICS.map((h) => ({ heuristic: h, score: byHeuristic[h] })).sort((a, b) => b.score - a.score)[0];
  const oracle = per.reduce((s, x) => s + Math.max(...HEURISTICS.map((h) => x[h])), 0) / possible;
  return { byHeuristic, best, oracle };
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* Structure                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------------ */

/** Reference exhibits: documented context to correlate against (inventory, approved tooling, allow-lists, policy). */
const REFERENCE_TITLE = /\b(inventory|cmdb|approved|allow-?list|baseline|change (calendar|ticket|record)s?|asset|owners?|policy|runbook|documented|sanctioned|whitelist|service accounts?)\b/i;
export const isReferenceExhibit = (a: Artifact) => a.role === 'reference' || (a.role === undefined && REFERENCE_TITLE.test(a.title));

/** Data rows of an exhibit (header and rule lines of aligned tables excluded). */
export function dataLines(a: Artifact): number {
  return a.lines.filter((l) => l.trim() && !/^[-=+| ]+$/.test(l)).length - (a.kind === 'table' ? 1 : 0);
}

export interface Structure {
  exhibits: number;
  /** Longest log/table exhibit, in data lines. */
  maxLines: number;
  totalLines: number;
  /** Share of log/table lines cited as evidence by the shown tasks. */
  signal: number;
  /** Tasks whose evidence spans two or more exhibits. */
  correlation: number;
  /** Tasks whose evidence cites a reference exhibit. */
  reference: number;
  hasReference: boolean;
  /** Reference exhibit is the last exhibit. */
  referenceLast: boolean;
  /** Average options on choice tasks. */
  options: number;
  tasks: number;
}

export function structureOf(pbq: GeneratedPbq): Structure {
  const logs = pbq.artifacts.filter((a) => a.kind === 'log' || a.kind === 'table');
  const cited = new Set(pbq.tasks.flatMap((t) => t.evidenceRefs.flatMap((e) => e.lines.map((l) => `${e.artifactId}:${l}`))));
  const logIds = new Set(logs.map((a) => a.id));
  const citedLog = [...cited].filter((k) => logIds.has(k.split(':')[0])).length;
  const totalLog = logs.reduce((s, a) => s + dataLines(a), 0);
  const refIds = new Set(pbq.artifacts.filter(isReferenceExhibit).map((a) => a.id));
  const spans = (t: Task) => new Set(t.evidenceRefs.filter((e) => e.lines.length).map((e) => e.artifactId));
  const choice = pbq.tasks.filter((t) => t.type !== 'terminal');
  return {
    exhibits: pbq.artifacts.length,
    maxLines: Math.max(0, ...logs.map(dataLines)),
    totalLines: pbq.artifacts.reduce((s, a) => s + dataLines(a), 0),
    signal: totalLog ? citedLog / totalLog : 0,
    correlation: pbq.tasks.filter((t) => spans(t).size >= 2).length,
    reference: pbq.tasks.filter((t) => [...spans(t)].some((id) => refIds.has(id))).length,
    hasReference: refIds.size > 0,
    referenceLast: refIds.has(pbq.artifacts[pbq.artifacts.length - 1]?.id ?? ''),
    options: choice.length ? choice.reduce((s, t) => s + t.options.length, 0) / choice.length : 0,
    tasks: pbq.tasks.length,
  };
}
