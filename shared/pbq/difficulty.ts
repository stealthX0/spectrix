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
  /** Max lines of a log exhibit. */
  maxLogLines: number;
}

export const DIFFICULTY: Record<Level, DifficultyKnobs> = {
  1: { level: 1, label: 'L1 Foundation', tasks: [3, 4], falsePositives: [0, 1], plausibleMin: 0, mixedFormat: false, noise: [2, 5], targetMinutes: [5, 8], maxLogLines: 25 },
  2: { level: 2, label: 'L2 Exam level', tasks: [4, 5], falsePositives: [1, 2], plausibleMin: 1, mixedFormat: false, noise: [5, 9], targetMinutes: [8, 12], maxLogLines: 25 },
  3: { level: 3, label: 'L3 Above exam', tasks: [5, 6], falsePositives: [2, 3], plausibleMin: 2, mixedFormat: true, noise: [8, 14], targetMinutes: [12, 16], maxLogLines: 40 },
};

export const LEVELS: readonly Level[] = [1, 2, 3];
export const isLevel = (n: unknown): n is Level => n === 1 || n === 2 || n === 3;
export const knobs = (l: Level) => DIFFICULTY[l];
/** Every template must build at least this many tasks for the level. */
export const tasksNeeded = (l: Level) => DIFFICULTY[l].tasks[1];
