/**
 * Reference ablation (review 3): proves that tasks citing the reference exhibit really need it. The template's
 * independent solver runs again on a view whose reference exhibit keeps only its header rows; every task whose evidence
 * cites that exhibit must then come out differently (another key, no key, or a solver problem). A task the solver still
 * answers the same way without the reference exhibit does not depend on correlation, whatever its evidence says.
 *
 * Pure. Used by the tests (it doubles the solver work, so the runtime guard does not run it).
 */
import { keysEqual } from '../guard';
import { solverView } from '../solverView';
import type { Level, PbqSegment, PbqTemplate } from '../types';

export function referenceAblationProblems(template: PbqTemplate, segment: PbqSegment, level: Level): string[] {
  const refs = segment.artifacts.filter((a) => a.role === 'reference');
  if (!refs.length) return [];
  const refIds = new Set(refs.map((a) => a.id));
  const dependent = segment.tasks.filter((t) => t.evidenceRefs.some((e) => refIds.has(e.artifactId) && e.lines.length));
  if (!dependent.length) return [];
  // Header and rule lines stay, so a parser still finds the table; every data row is gone.
  const blanked: PbqSegment = { ...segment, artifacts: segment.artifacts.map((a) => (refIds.has(a.id) ? { ...a, lines: a.lines.slice(0, a.kind === 'table' ? 2 : 0) } : a)) };
  let keys: Record<string, unknown> = {};
  let failed = false;
  try {
    const v = solverView(blanked);
    const res = v.unmap(template.solve(v.view, level));
    keys = res.keys;
    failed = res.problems.length > 0;
  } catch {
    failed = true;
  }
  if (failed) return [];
  return dependent
    .filter((t) => keysEqual(t.type, t.key, keys[t.id] as never))
    .map((t) => `${template.id}: task ${t.id} cites the reference exhibit but the solver answers it the same without it`);
}
