/** Shared helpers for the PBQ test suites. */
import { TOPIC_LOADERS } from '../shared/pbq/registry';
import { TOPIC_IDS } from '../shared/pbq/topics';
import type { PbqTemplate } from '../shared/pbq/types';

export const SEEDS = Math.max(5, Number(process.env.PBQ_SEEDS ?? 300) || 300);

export async function allTemplates(): Promise<PbqTemplate[]> {
  const mods = await Promise.all(TOPIC_IDS.map((t) => TOPIC_LOADERS[t]()));
  return mods.flatMap((m) => m.templates);
}

export { lineTime, timeOrderProblems } from '../shared/pbq/audit/timeOrder';
