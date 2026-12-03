/**
 * Runtime self-check: schema validation + each template's independent solver. Generated seeds are re-rolled (up to
 * MAX_TRIES) on failure or fingerprint collision; an entered code or a replay is never re-rolled.
 */
import { auditProblems } from './audit';
import { crossTaskLeakProblems, structureProblems } from './audit/difficulty';
import { assemble, buildSegments, type BuiltSegment } from './generate';
import { deriveSeed } from './rng';
import { solverView } from './solverView';
import { normalizeAnswer } from './terminal';
import type { AnswerKey, GeneratedPbq, Level, PbqTemplate, TaskType } from './types';
import { validatePbq } from './validate';

export const MAX_TRIES = 20;

export function keysEqual(type: TaskType, a: AnswerKey, b: AnswerKey | undefined): boolean {
  if (!b) return false;
  if (type === 'dropdown' || type === 'match') {
    const ra = a.rows ?? {};
    const rb = b.rows ?? {};
    const ka = Object.keys(ra).sort();
    return ka.length === Object.keys(rb).length && ka.every((k) => ra[k] === rb[k]);
  }
  if (type === 'terminal') return normalizeAnswer(a.text) !== '' && normalizeAnswer(a.text) === normalizeAnswer(b.text);
  const ia = a.ids ?? [];
  const ib = b.ids ?? [];
  if (ia.length !== ib.length) return false;
  if (type === 'order') return ia.every((x, i) => x === ib[i]);
  const sb = new Set(ib);
  return ia.every((x) => sb.has(x));
}

/** Problems with a generated PBQ: validation + solver disagreement. */
export function selfCheck(templates: readonly PbqTemplate[], seed: number, level: Level): { pbq?: GeneratedPbq; problems: string[] } {
  let built;
  let pbq: GeneratedPbq;
  try {
    built = buildSegments(templates, seed, level);
    pbq = assemble(built, seed, level);
  } catch (e) {
    return { problems: [`generation threw: ${e instanceof Error ? e.message : String(e)}`] };
  }
  return { pbq, problems: checkBuilt(built, pbq, level) };
}

/**
 * Every check on already-built segments and their assembled PBQ: schema validation, the shared audit checks and each
 * template's independent solver on the redacted view. The tests (including mutation tests) call this directly.
 */
export function checkBuilt(built: readonly BuiltSegment[], pbq: GeneratedPbq, level: Level): string[] {
  // Cross-task leaks (review 3): among the tasks shown, and among every task each template built (a PBQ shows a
  // seeded sample, so any two of them can appear together).
  const problems = [...validatePbq(pbq), ...auditProblems(pbq)];
  if (built.length > 1) problems.push(...crossTaskLeakProblems(pbq.tasks, pbq.artifacts));
  // Review-3 structure targets, for templates that have been brought up to them.
  if (built.length === 1 && built[0].template.review3) problems.push(...structureProblems(pbq, level));
  built.forEach((b) => {
    problems.push(...crossTaskLeakProblems(b.segment.tasks, b.segment.artifacts).map((x) => `${b.template.id} ${x}`));
    let res;
    try { const v = solverView(b.segment); res = v.unmap(b.template.solve(v.view, level)); } catch (e) { problems.push(`${b.template.id} solver threw: ${e instanceof Error ? e.message : String(e)}`); return; }
    problems.push(...res.problems.map((p) => `${b.template.id} solver: ${p}`));
    // Every task the template built, not only those this PBQ shows: a shown task can come from anywhere in the list.
    for (const t of b.segment.tasks) {
      if (!keysEqual(t.type, t.key, res.keys[t.id])) problems.push(`${b.template.id} solver disagrees on ${t.id}`);
    }
  });
  return problems;
}

export interface GuardOptions {
  /** True for freshly generated seeds; false for entered codes and replays (never re-rolled). */
  reroll: boolean;
  /** Fingerprint collision test (recent history); only consulted when reroll is true. */
  collides?: (fingerprint: string[]) => boolean;
  /** Called for every self-check failure (stored in the capped selfcheck list). */
  onFailure?: (code: string, reason: string) => void;
}

export type GuardResult = { ok: true; pbq: GeneratedPbq; tries: number } | { ok: false; error: string; problems: string[] };

export function generateChecked(templates: readonly PbqTemplate[], seed: number, level: Level, opts: GuardOptions): GuardResult {
  let s = seed >>> 0;
  let last: string[] = [];
  let fallback: GeneratedPbq | undefined;
  const tries = opts.reroll ? MAX_TRIES : 1;
  for (let i = 0; i < tries; i++) {
    const { pbq, problems } = selfCheck(templates, s, level);
    if (pbq && !problems.length) {
      if (!opts.reroll || !opts.collides?.(pbq.fingerprint)) return { ok: true, pbq, tries: i + 1 };
      fallback ??= pbq;
    } else {
      last = problems;
      opts.onFailure?.(pbq?.code ?? `${templates.map((t) => `${t.id}@${t.version}`).join('+')}/${s}/${level}`, problems.slice(0, 3).join('; '));
    }
    s = deriveSeed(seed, `reroll${i}`);
  }
  // Every valid candidate collided with recent history: use the first valid one rather than fail.
  if (fallback) return { ok: true, pbq: fallback, tries };
  return {
    ok: false,
    problems: last,
    error: opts.reroll ? 'Could not build a valid question from this template. Try another.' : 'This code did not pass the self-check, so it was not shown. Check the code or try another.',
  };
}
