/** Turns templates + seed + level into a GeneratedPbq. Pure and deterministic. */
import { crossTaskLeakProblems, crossTaskLeaks } from './audit/difficulty';
import { serialize } from './code';
import { drawCoreFacts } from './core';
import { DIFFICULTY } from './difficulty';
import { createRng, deriveSeed, splitStreams } from './rng';
import type { Artifact, EvidenceRef, GeneratedPbq, Level, PbqSegment, PbqTemplate, Task } from './types';

const LETTERS = 'ABCDEFGH';

/** Per-segment task budget in a mixed chain. */
export function mixedTaskBudget(n: number, level: Level): number[] {
  const total = DIFFICULTY[level].tasks[1];
  const base = Math.floor(total / n);
  return Array.from({ length: n }, (_, i) => base + (i < total % n ? 1 : 0));
}

export interface BuiltSegment { template: PbqTemplate; segment: PbqSegment }

export function buildSegments(templates: readonly PbqTemplate[], seed: number, level: Level): BuiltSegment[] {
  if (templates.length === 1) {
    const t = templates[0];
    const rng = splitStreams(seed);
    return [{ template: t, segment: t.build(t.drawFacts(rng, level), rng, level) }];
  }
  const core = drawCoreFacts(createRng(deriveSeed(seed, 'core')));
  return templates.map((t, i) => {
    const rng = splitStreams(seed, `#${i}`);
    return { template: t, segment: t.build(t.drawFacts(rng, level, core), rng, level) };
  });
}

/** Tasks every PBQ keeps: the first ones identify the main finding that later prompts refer back to. */
export const ANCHOR_TASKS = 2;

/**
 * Chooses `n` of a segment's tasks: the anchors, then a seeded sample of the rest, kept in build order. Templates build
 * more tasks than a level shows, so every task (containment, ordering, controls...) gets practised, not just the first
 * few. Pure: the choice depends only on the seed and the label.
 */
export function pickTasks<T>(tasks: readonly T[], n: number, seed: number, label: string): T[] {
  if (tasks.length <= n) return [...tasks];
  const keep = Math.min(ANCHOR_TASKS, n);
  const rest = tasks.slice(keep).map((t, i) => ({ t, i }));
  const chosen = createRng(deriveSeed(seed, `taskpick${label}`)).sample(rest, n - keep).sort((a, b) => a.i - b.i);
  return [...tasks.slice(0, keep), ...chosen.map((x) => x.t)];
}

/** Renames exhibit ids (A, B, ...) across segments and prefixes task ids for mixed chains. */
function remap(seg: PbqSegment, artStart: number, prefix: string, kept: readonly Task[]): { artifacts: Artifact[]; tasks: Task[]; walk: PbqSegment['walkthrough'] } {
  const used = new Set(kept.flatMap((t) => [...t.exhibitRefs, ...t.evidenceRefs.map((e) => e.artifactId)]));
  const map = new Map<string, string>();
  const artifacts = seg.artifacts.filter((a) => used.has(a.id)).map((a, i) => { const id = LETTERS[artStart + i]; map.set(a.id, id); return { ...a, id }; });
  const mapRefs = (r: EvidenceRef[]) => r.map((e) => ({ ...e, artifactId: map.get(e.artifactId) ?? e.artifactId }));
  const mapText = (s: string) => s.replace(/\bExhibit ([A-H])\b/g, (_, l: string) => `Exhibit ${map.get(l) ?? l}`);
  const tasks = kept.map((t) => ({
    ...t,
    id: prefix + t.id,
    prompt: mapText(t.prompt),
    hints: [mapText(t.hints[0]), mapText(t.hints[1])] as [string, string],
    reason: mapText(t.reason),
    explanations: Object.fromEntries(Object.entries(t.explanations).map(([k, v]) => [k, mapText(v)])),
    more: t.more ? mapText(t.more) : undefined,
    exhibitRefs: t.exhibitRefs.map((r) => map.get(r) ?? r),
    evidenceRefs: mapRefs(t.evidenceRefs),
  }));
  const mentions = (s: string) => [...s.matchAll(/\bExhibit ([A-H])\b/g)].map((m) => m[1]);
  const walk = seg.walkthrough
    .filter((w) => (w.evidenceRefs ?? []).every((e) => map.has(e.artifactId)) && mentions(w.text).every((l) => map.has(l)))
    .map((w) => ({ text: mapText(w.text), evidenceRefs: w.evidenceRefs ? mapRefs(w.evidenceRefs) : undefined }));
  return { artifacts, tasks, walk };
}

/**
 * Candidate task picks per segment of a mixed chain: the usual pick first; then picks without the tasks that leak to or
 * from another segment (`avoid`, most targeted first); then reseeded picks; then picks without anchors.
 */
function candidatePicks(tasks: readonly Task[], n: number, seed: number, label: string, avoid: readonly (readonly Task[])[] = []): Task[][] {
  const out: Task[][] = [pickTasks(tasks, n, seed, label)];
  for (const drop of avoid) {
    const rest = tasks.filter((t) => !drop.includes(t));
    if (drop.length && rest.length >= n) out.push(pickTasks(rest, n, seed, label));
  }
  for (let k = 1; k <= 4; k++) out.push(pickTasks(tasks, n, seed, `${label}~${k}`));
  // Later prompts refer to earlier findings neutrally ("the beaconing host"), so a segment can drop its anchors.
  for (let k = 0; k < 4; k++) out.push(createRng(deriveSeed(seed, `taskpick${label}!${k}`)).sample(tasks.map((t, i) => ({ t, i })), Math.min(n, tasks.length)).sort((a, b) => a.i - b.i).map((x) => x.t));
  return out;
}

/** n tasks chosen greedily to add the fewest new exhibits (ties: earlier task first), shown in their built order. */
function compactPick(tasks: readonly Task[], n: number): Task[] {
  const refs = (t: Task) => [...t.exhibitRefs, ...t.evidenceRefs.map((e) => e.artifactId)];
  const seen = new Set<string>();
  const chosen = new Set<Task>();
  while (chosen.size < Math.min(n, tasks.length)) {
    let best: Task | undefined; let cost = Infinity;
    for (const t of tasks) { if (chosen.has(t)) continue; const c = new Set(refs(t).filter((r) => !seen.has(r))).size; if (c < cost) { best = t; cost = c; } }
    chosen.add(best!); for (const r of refs(best!)) seen.add(r);
  }
  return tasks.filter((t) => chosen.has(t));
}

/** The most exhibits a mixed PBQ may show (validate.ts checks the same limit; LETTERS runs A to H). */
export const MAX_MIXED_ARTIFACTS = 8;

/**
 * Mixed chains share one story (the same hosts, accounts and addresses), so a task in one segment can name the answer
 * to a task in another. Picks the first combination of candidate task sets, in a fixed order, whose shown tasks leak
 * nothing to each other; when none does, keeps the usual pick and lets the guard re-roll the seed.
 */
export function leakFreePicks(built: readonly BuiltSegment[], budget: readonly number[], seed: number): Task[][] {
  const artifacts = built.flatMap((b) => b.segment.artifacts);
  // Leaks between segments over every task built: dropping either side of a pair removes that leak.
  const segOf = new Map(built.flatMap((b, i) => b.segment.tasks.map((t) => [t, i] as const)));
  const cross = crossTaskLeaks(built.flatMap((b) => b.segment.tasks), artifacts).filter((l) => segOf.get(l.answer) !== segOf.get(l.by));
  const cands = built.map((b, i) => {
    const by = [...new Set(cross.filter((l) => segOf.get(l.by) === i).map((l) => l.by))];
    const answer = [...new Set(cross.filter((l) => segOf.get(l.answer) === i).map((l) => l.answer))];
    return candidatePicks(b.segment.tasks, budget[i], seed, `#${i}`, [by, answer, [...by, ...answer]]);
  });
  const combos: number[][] = [];
  const walk = (i: number, acc: number[]) => {
    if (i === cands.length) { combos.push(acc); return; }
    for (let k = 0; k < cands[i].length; k++) walk(i + 1, [...acc, k]);
  };
  walk(0, []);
  combos.sort((a, b) => a.reduce((x, y) => x + y, 0) - b.reduce((x, y) => x + y, 0));
  // A segment shows only the exhibits its picked tasks use (see remap); a mixed PBQ holds at most MAX_MIXED_ARTIFACTS.
  const shown = (picks: readonly Task[][]) => picks.reduce((sum, ts) => sum + new Set(ts.flatMap((t) => [...t.exhibitRefs, ...t.evidenceRefs.map((e) => e.artifactId)])).size, 0);
  for (const c of combos) {
    const picks = c.map((k, i) => cands[i][k]);
    if (shown(picks) <= MAX_MIXED_ARTIFACTS && !crossTaskLeakProblems(picks.flat(), artifacts).length) return picks;
  }
  // Only when every combination above shows too many exhibits or leaks: add each segment's most compact pick (the tasks
  // that add the fewest new exhibits, greedily) and try again. Seeds that found a pick above keep it.
  const compact = built.map((b, i) => compactPick(b.segment.tasks, budget[i]));
  for (const c of combos) {
    for (let j = 0; j < cands.length; j++) {
      const picks = c.map((k, i) => (i === j ? compact[i] : cands[i][k]));
      if (shown(picks) <= MAX_MIXED_ARTIFACTS && !crossTaskLeakProblems(picks.flat(), artifacts).length) return picks;
    }
  }
  if (shown(compact) <= MAX_MIXED_ARTIFACTS && !crossTaskLeakProblems(compact.flat(), artifacts).length) return compact;
  return cands.map((c) => c[0]);
}

export function assemble(built: readonly BuiltSegment[], seed: number, level: Level): GeneratedPbq {
  const k = DIFFICULTY[level];
  const code = serialize({ templates: built.map((b) => ({ id: b.template.id, version: b.template.version })), seed, level });
  if (built.length === 1) {
    const { segment: s } = built[0];
    const order = createRng(deriveSeed(seed, 'taskcount'));
    const n = order.int(k.tasks[0], k.tasks[1]);
    if (s.tasks.length < n) throw new Error(`${s.templateId} built ${s.tasks.length} tasks, needs ${n}`);
    return {
      code, templateIds: [s.templateId], seed, level, title: s.title, intro: s.intro, context: s.context, variant: s.variant,
      artifacts: s.artifacts, tasks: pickTasks(s.tasks, n, seed, ''), walkthrough: s.walkthrough, targetMinutes: k.targetMinutes,
      fingerprint: s.fingerprint, attribution: s.attribution, metas: [s.meta],
    };
  }
  const budget = mixedTaskBudget(built.length, level);
  const picks = leakFreePicks(built, budget, seed);
  let art = 0;
  const artifacts: Artifact[] = [];
  const tasks: Task[] = [];
  const walkthrough: PbqSegment['walkthrough'] = [];
  built.forEach((b, i) => {
    const r = remap(b.segment, art, `s${i + 1}-`, picks[i]);
    art += r.artifacts.length;
    artifacts.push(...r.artifacts);
    tasks.push(...r.tasks);
    walkthrough.push(...r.walk);
  });
  const segs = built.map((b) => b.segment);
  return {
    code, templateIds: segs.map((s) => s.templateId), seed, level,
    title: segs.map((s) => s.title).join(' → '),
    intro: segs.map((s) => s.intro).join(' '),
    context: segs[0].context,
    variant: segs.map((s) => s.variant).join('+'),
    artifacts, tasks, walkthrough, targetMinutes: k.targetMinutes,
    fingerprint: [...new Set(segs.flatMap((s) => s.fingerprint))],
    attribution: segs.find((s) => s.attribution)?.attribution,
    metas: segs.map((s) => s.meta),
  };
}

export function generate(templates: readonly PbqTemplate[], seed: number, level: Level): GeneratedPbq {
  return assemble(buildSegments(templates, seed, level), seed, level);
}
