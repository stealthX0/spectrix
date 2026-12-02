/** Turns templates + seed + level into a GeneratedPbq. Pure and deterministic. */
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
  let art = 0;
  const artifacts: Artifact[] = [];
  const tasks: Task[] = [];
  const walkthrough: PbqSegment['walkthrough'] = [];
  built.forEach((b, i) => {
    const r = remap(b.segment, art, `s${i + 1}-`, pickTasks(b.segment.tasks, budget[i], seed, `#${i}`));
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
