/** Partial-credit scoring. Fractions are exact; rounding is for display only. */
import { normalizeAnswer } from './terminal';
import type { Answer, Mode, Task } from './types';

export const HINT_COST = 0.1;

export interface TaskScore { taskId: string; fraction: number; points: number; earned: number; hintsUsed: number; correct: boolean; answered: boolean }

const uniq = (ids: readonly string[]) => [...new Set(ids)];

/** Raw fraction in [0, 1] before hint penalties. */
export function taskFraction(task: Pick<Task, 'type' | 'key'>, answer: Answer | undefined): number {
  const key = task.key;
  switch (task.type) {
    case 'single': {
      const ids = answer?.ids ?? [];
      return ids.length === 1 && key.ids?.[0] === ids[0] ? 1 : 0;
    }
    case 'multi':
    case 'hotspot': {
      const want = new Set(key.ids ?? []);
      if (!want.size) return 0;
      const got = uniq(answer?.ids ?? []);
      const right = got.filter((id) => want.has(id)).length;
      const wrong = got.length - right;
      return Math.max(0, (right - wrong) / want.size);
    }
    case 'dropdown':
    case 'match': {
      const rows = key.rows ?? {};
      const ids = Object.keys(rows);
      if (!ids.length) return 0;
      const got = answer?.rows ?? {};
      return ids.filter((r) => got[r] !== undefined && got[r] === rows[r]).length / ids.length;
    }
    case 'order': {
      const want = key.ids ?? [];
      const got = answer?.ids ?? [];
      if (want.length < 2 || !got.length) return 0;
      const pos = new Map(got.map((id, i) => [id, i]));
      let ok = 0;
      for (let i = 0; i < want.length - 1; i++) {
        const a = pos.get(want[i]);
        const b = pos.get(want[i + 1]);
        if (a !== undefined && b !== undefined && b === a + 1) ok++;
      }
      return ok / (want.length - 1);
    }
    case 'terminal': {
      const want = normalizeAnswer(key.text);
      return want !== '' && normalizeAnswer(answer?.text) === want ? 1 : 0;
    }
  }
}

export function isAnswered(task: Pick<Task, 'type' | 'rows'>, answer: Answer | undefined): boolean {
  if (!answer) return false;
  if (task.type === 'dropdown' || task.type === 'match') {
    const rows = task.rows ?? [];
    return rows.length > 0 && rows.every((r) => !!answer.rows?.[r.id]);
  }
  if (task.type === 'terminal') return normalizeAnswer(answer.text) !== '';
  return (answer.ids?.length ?? 0) > 0;
}

export function scoreTask(task: Task, answer: Answer | undefined, hintsUsed: number, mode: Mode): TaskScore {
  const fraction = taskFraction(task, answer);
  const hints = mode === 'practice' ? Math.max(0, Math.min(2, hintsUsed)) : 0;
  const earned = Math.max(0, fraction * task.points - hints * HINT_COST * task.points);
  return { taskId: task.id, fraction, points: task.points, earned, hintsUsed: hints, correct: fraction >= 1 - 1e-9, answered: isAnswered(task, answer) };
}

export interface PbqScore { tasks: TaskScore[]; earned: number; possible: number; pct: number }

export function scorePbq(tasks: readonly Task[], answers: Record<string, Answer | undefined>, hints: Record<string, number>, mode: Mode): PbqScore {
  const scored = tasks.map((t) => scoreTask(t, answers[t.id], hints[t.id] ?? 0, mode));
  const earned = scored.reduce((s, t) => s + t.earned, 0);
  const possible = scored.reduce((s, t) => s + t.points, 0);
  return { tasks: scored, earned, possible, pct: possible ? earned / possible : 0 };
}

/** Whole-percent display. */
export const pctText = (fraction: number) => `${Math.round(fraction * 100)}%`;
