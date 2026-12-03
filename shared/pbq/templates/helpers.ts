/** Task builders shared by all templates: stable ids, seeded option order, consistent shapes. */
import type { Rng } from '../rng';
import { topicInfo } from '../topics';
import { table } from '../text';
import type { Artifact, Diagram, DomainName, EvidenceRef, Option, Task, TopicId } from '../types';

export interface Opt { id: string; text: string; why: string }
interface Base {
  id: string; prompt: string; exhibitRefs: string[]; concept: string; topic: TopicId; domain?: DomainName; points?: number;
  reason: string; takeaway: string; hints: [string, string]; evidence: EvidenceRef[]; more?: string; plausible?: string[]; rules?: string[];
}

const common = (b: Base) => ({
  id: b.id, prompt: b.prompt, exhibitRefs: b.exhibitRefs, concept: b.concept, topic: b.topic, domain: b.domain ?? topicInfo(b.topic).domain,
  points: b.points ?? 1, reason: b.reason, takeaway: b.takeaway, hints: b.hints, evidenceRefs: b.evidence, more: b.more,
  plausible: b.plausible?.length ? b.plausible : undefined, rules: b.rules,
});
const optList = (opts: Opt[]): Option[] => opts.map((o) => ({ id: o.id, text: o.text }));
const whyMap = (opts: Opt[]) => Object.fromEntries(opts.map((o) => [o.id, o.why]));

export function single(b: Base & { options: Opt[]; correct: string }, order: Rng): Task {
  const options = order.shuffle(b.options);
  return { ...common(b), type: 'single', options: optList(options), key: { ids: [b.correct] }, explanations: whyMap(options) };
}

export function multi(b: Base & { options: Opt[]; correct: string[]; announceCount?: boolean }, order: Rng): Task {
  const options = order.shuffle(b.options);
  return {
    ...common(b), type: 'multi', options: optList(options), key: { ids: [...b.correct] }, explanations: whyMap(options),
    selectCount: b.announceCount === false ? undefined : b.correct.length,
  };
}

/** Ordering task: items shown in a seeded order that is never the key order. */
export function ordering(b: Base & { items: Opt[]; correctOrder: string[] }, order: Rng): Task {
  let shown = order.shuffle(b.items);
  if (shown.map((x) => x.id).join() === b.correctOrder.join()) shown = [...shown.slice(1), shown[0]];
  return { ...common(b), type: 'order', options: optList(shown), key: { ids: [...b.correctOrder] }, explanations: whyMap(b.items) };
}

export interface RowSpec { id: string; label: string; correct: string; why: string }
export function rowsTask(type: 'dropdown' | 'match', b: Base & { rows: RowSpec[]; choices: Option[] }, order: Rng): Task {
  const rows = order.shuffle(b.rows);
  return {
    ...common(b), type, rows: rows.map((r) => ({ id: r.id, label: r.label })), options: b.choices,
    key: { rows: Object.fromEntries(rows.map((r) => [r.id, r.correct])) }, explanations: Object.fromEntries(rows.map((r) => [r.id, r.why])),
  };
}

/** Typed-answer task solved with the simulated terminal over the named exhibits. */
export function terminalTask(b: Base & { answer: string; answerHint: string; why: string }): Task {
  return { ...common(b), type: 'terminal', options: [], key: { text: b.answer }, explanations: { answer: b.why }, answerHint: b.answerHint };
}

export function hotspot(b: Base & { diagram: Diagram; targets: Opt[]; correct: string[] }, order: Rng): Task {
  const options = order.shuffle(b.targets);
  return { ...common(b), type: 'hotspot', diagram: b.diagram, options: optList(options), key: { ids: [...b.correct] }, explanations: whyMap(options), selectCount: b.correct.length };
}

/** 1-based line numbers of lines matching a predicate. */
export const linesWhere = (lines: readonly string[], pred: (l: string) => boolean) => lines.flatMap((l, i) => (pred(l) ? [i + 1] : []));
export const ev = (artifactId: string, lines: number[]): EvidenceRef => ({ artifactId, lines });

/**
 * A reference exhibit (review 3): documented context the analyst correlates the evidence against, such as an asset
 * inventory, approved administrative tools and accounts, a change calendar or an allow-list. It should hold decoy rows
 * that are relevant but not decisive, and some of its rows should change the naive answer (approved activity that looks
 * malicious, an unapproved account that looks routine). Usually the last exhibit, but not always (position is not a tell).
 */
export function referenceExhibit(spec: { id: string; title: string; source: string; columns: string[]; rows: string[][] }): Artifact {
  return { id: spec.id, kind: 'table', title: spec.title, source: spec.source, lines: table(spec.columns, spec.rows), ordered: false, role: 'reference' };
}
