/**
 * Benign-variant tells (review 3, phase 3). A template that can end in a fully benign alert must not give that away
 * before the analysis: the title, intro, exhibit titles, task list, task order, prompts and option counts of benign
 * PBQs must be indistinguishable from those of the malicious PBQs of the same template and level.
 *
 * Features: title, intro, context, exhibit count, kind and title of each exhibit, the built task list in order, and
 * each shown task's prompt and shape (type, option, row and select counts). Every surface feature is normalized (scenario values such as hosts, users, addresses and times become placeholders,
 * digits become 9). Two rules over a sample of seeds:
 *  1. Every feature value a benign PBQ shows also occurs in some malicious PBQ (benign PBQs use the same skeleton).
 *  2. No feature value that most malicious PBQs show is absent from every benign PBQ (no malicious-only marker), once
 *     the sample holds enough benign PBQs for the absence to mean something.
 *
 * Pure. Used by tests and by the audit script.
 */
import type { GeneratedPbq } from '../types';
import { factsIn } from './consistency';

/** Replaces scenario values with placeholders so features compare skeletons, not names. */
export function skeleton(text: string): string {
  let s = text;
  const fs = factsIn(text).sort((a, b) => b.value.length - a.value.length);
  for (const f of fs) s = s.split(f.value).join(`<${f.kind}>`);
  // Proper names of two or more capitalized words (the organization) vary by seed; "Exhibit C" is not one.
  s = s.replace(/\b[A-Z][a-z]+(?: [A-Z][a-z]+)+\b/g, '<name>');
  return s.replace(/\d+/g, '9').replace(/\s+/g, ' ').trim();
}

/** The surface features a candidate sees before answering, as "feature: value" strings. */
export function surfaceFeatures(p: GeneratedPbq, built?: readonly string[]): string[] {
  const out = [
    `title: ${skeleton(p.title)}`,
    `intro: ${skeleton(p.intro)}`,
    `context: ${skeleton(p.context)}`,
    `exhibit count: ${p.artifacts.length}`,
  ];
  // The shown order is a seeded sample of the built list (generate.pickTasks), the same draw for every outcome, so the
  // built list in its order is what must match; a sample's own order would differ by chance alone.
  if (built) out.push(`task list: ${built.join(',')}`);
  p.artifacts.forEach((a, i) => out.push(`exhibit ${i + 1}: ${a.kind} | ${skeleton(a.title)}`));
  for (const t of p.tasks) {
    out.push(`task ${t.id} prompt: ${skeleton(t.prompt)}`);
    out.push(`task ${t.id} shape: ${t.type} ${t.options.length} options ${(t.rows ?? []).length} rows${t.selectCount ? ` select ${t.selectCount}` : ''}`);
  }
  return out;
}

export interface TellSample { outcome: 'malicious' | 'benign'; pbq: GeneratedPbq; /** Ids of every task the template built, in order. */ built?: string[] }

/** Problems: features that tell benign PBQs apart from malicious ones. `minBenign`: rule 2 applies from this many. */
export function benignTellProblems(samples: readonly TellSample[], opts: { minBenign?: number; markerShare?: number } = {}): string[] {
  const benign = samples.filter((s) => s.outcome === 'benign');
  const mal = samples.filter((s) => s.outcome !== 'benign');
  if (!benign.length || !mal.length) return [];
  const count = (group: readonly TellSample[]) => {
    const m = new Map<string, number>();
    for (const s of group) for (const f of new Set(surfaceFeatures(s.pbq, s.built))) m.set(f, (m.get(f) ?? 0) + 1);
    return m;
  };
  const b = count(benign);
  const m = count(mal);
  const p: string[] = [];
  for (const [f, n] of b) if (!m.has(f)) p.push(`benign tell: only benign PBQs show "${f.slice(0, 140)}" (${n} of ${benign.length})`);
  if (benign.length >= (opts.minBenign ?? 8)) {
    const share = opts.markerShare ?? 0.5;
    for (const [f, n] of m) if (n / mal.length >= share && !b.has(f)) p.push(`malicious tell: ${Math.round((n / mal.length) * 100)}% of malicious PBQs show "${f.slice(0, 140)}" and no benign PBQ does`);
  }
  return p;
}
