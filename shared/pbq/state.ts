/** Pure reducer for one PBQ in progress (answers, hints, flags, marks, confidence). No DOM. */
import type { Answer, Mode } from './types';

export interface PbqState {
  code: string;
  mode: Mode;
  answers: Record<string, Answer>;
  /** Hints used per task; never decreases (survives reset and refresh). */
  hints: Record<string, number>;
  flags: string[];
  confidence: Record<string, 'sure' | 'unsure'>;
  marks: Record<string, number[]>;
  scratch: string;
  active: number;
  submitted: boolean;
  attemptId: string;
}

export type PbqAction =
  | { type: 'answer'; taskId: string; answer: Answer }
  | { type: 'reset'; taskId: string }
  /** Whole-PBQ reset: clears every answer, confidence rating and flag and returns to task 1. Hints used, line marks
   * and the scratchpad are kept (hints are never refunded; marks and notes are the candidate's own aids). */
  | { type: 'reset-all' }
  | { type: 'hint'; taskId: string; max: number }
  | { type: 'flag'; taskId: string }
  | { type: 'confidence'; taskId: string; value: 'sure' | 'unsure' | null }
  | { type: 'mark'; artifactId: string; line: number }
  | { type: 'scratch'; text: string }
  | { type: 'goto'; index: number; count: number }
  | { type: 'submit' };

export const SCRATCH_MAX = 5000;

export function initPbqState(code: string, mode: Mode, attemptId: string): PbqState {
  return { code, mode, answers: {}, hints: {}, flags: [], confidence: {}, marks: {}, scratch: '', active: 0, submitted: false, attemptId };
}

export function pbqReducer(s: PbqState, a: PbqAction): PbqState {
  switch (a.type) {
    case 'goto': return { ...s, active: Math.max(0, Math.min(a.count - 1, a.index)) };
    case 'flag': return { ...s, flags: s.flags.includes(a.taskId) ? s.flags.filter((f) => f !== a.taskId) : [...s.flags, a.taskId] };
    case 'mark': {
      const cur = s.marks[a.artifactId] ?? [];
      const next = cur.includes(a.line) ? cur.filter((l) => l !== a.line) : [...cur, a.line].sort((x, y) => x - y);
      return { ...s, marks: { ...s.marks, [a.artifactId]: next } };
    }
    case 'scratch': return { ...s, scratch: a.text.slice(0, SCRATCH_MAX) };
    default: break;
  }
  if (s.submitted) return s; // read-only after submit; a second submit is a no-op
  switch (a.type) {
    case 'answer': return { ...s, answers: { ...s.answers, [a.taskId]: a.answer } };
    case 'reset': { const { [a.taskId]: _, ...rest } = s.answers; return { ...s, answers: rest }; }
    case 'reset-all': return { ...s, answers: {}, confidence: {}, flags: [], active: 0 };
    case 'hint': {
      if (s.mode !== 'practice') return s;
      const used = s.hints[a.taskId] ?? 0;
      return used >= a.max ? s : { ...s, hints: { ...s.hints, [a.taskId]: used + 1 } };
    }
    case 'confidence': {
      const { [a.taskId]: _, ...rest } = s.confidence;
      return { ...s, confidence: a.value ? { ...rest, [a.taskId]: a.value } : rest };
    }
    case 'submit': return { ...s, submitted: true };
  }
  return s;
}
