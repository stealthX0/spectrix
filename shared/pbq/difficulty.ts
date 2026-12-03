import type { Level } from './types';

/** Numeric knobs per level. Templates read them; tests check generated PBQs satisfy them. */
export interface DifficultyKnobs {
  level: Level;
  label: string;
  tasks: [number, number];
  falsePositives: [number, number];
  /** Minimum number of tasks with a deliberately plausible distractor. */
  plausibleMin: number;
  /** Mixed time zones or log formats (offsets always labeled). */
  mixedFormat: boolean;
  /** Noise lines added around the relevant entries, as a range. */
  noise: [number, number];
  /** Practice target (not an official limit), minutes. */
  targetMinutes: [number, number];
  /** Review-3 structure targets, enforced for templates that set `review3` (docs/pbq-difficulty-review.md). */
  targets: StructureTargets;
}

/**
 * Review-3 targets. Exhibits stay exam-sized: difficulty comes from correlation across exhibits, near-miss distractors
 * and the absence of giveaways, not from reading length.
 */
export interface StructureTargets {
  /** Exhibits a PBQ shows (the last one usually the reference exhibit). */
  minExhibits: number;
  /** Tasks whose evidence spans two or more exhibits. */
  minCorrelation: number;
  /** Tasks whose evidence cites the reference exhibit. */
  minReference: number;
  /** Data lines of the longest log or table exhibit, as a range. */
  logLines: [number, number];
  /** Largest share of log/table lines cited as evidence by the shown tasks (undefined: report only). */
  maxSignal?: number;
  /** Options on a single-answer task. */
  minSingleOptions: number;
  /** Tasks with a deliberately plausible (near-miss) distractor. */
  minPlausible: number;
  /** Best blind test-taking trick, as a share of points, averaged over seeds (undefined: report only). */
  maxBlind?: number;
}

export const DIFFICULTY: Record<Level, DifficultyKnobs> = {
  1: {
    level: 1, label: 'L1 Foundation', tasks: [3, 4], falsePositives: [0, 1], plausibleMin: 0, mixedFormat: false, noise: [2, 5], targetMinutes: [5, 8],
    targets: { minExhibits: 3, minCorrelation: 1, minReference: 1, logLines: [15, 25], minSingleOptions: 4, minPlausible: 0 },
  },
  2: {
    level: 2, label: 'L2 Exam level', tasks: [4, 5], falsePositives: [1, 2], plausibleMin: 1, mixedFormat: false, noise: [5, 9], targetMinutes: [8, 12],
    targets: { minExhibits: 3, minCorrelation: 2, minReference: 1, logLines: [30, 50], maxSignal: 0.25, minSingleOptions: 5, minPlausible: 2, maxBlind: 0.35 },
  },
  3: {
    level: 3, label: 'L3 Above exam', tasks: [5, 6], falsePositives: [2, 3], plausibleMin: 2, mixedFormat: true, noise: [8, 14], targetMinutes: [12, 16],
    targets: { minExhibits: 3, minCorrelation: 3, minReference: 2, logLines: [45, 75], maxSignal: 0.15, minSingleOptions: 6, minPlausible: 3, maxBlind: 0.3 },
  },
};

/**
 * Noise cap that templates not yet brought up to review 3 still use to size their logs, so their existing seeds stay
 * unchanged. It is not a validation limit: validation uses `targets.logLines` only (one source of truth). Remove it
 * once every template sets `review3`.
 */
export const LEGACY_LOG_CAP: Record<Level, number> = { 1: 25, 2: 25, 3: 40 };

export const LEVELS: readonly Level[] = [1, 2, 3];
export const isLevel = (n: unknown): n is Level => n === 1 || n === 2 || n === 3;
export const knobs = (l: Level) => DIFFICULTY[l];
/** Every template must build at least this many tasks for the level. */
export const tasksNeeded = (l: Level) => DIFFICULTY[l].tasks[1];
