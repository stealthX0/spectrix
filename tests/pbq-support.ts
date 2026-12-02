/** Shared helpers for the PBQ test suites. */
import { TOPIC_LOADERS } from '../shared/pbq/registry';
import { TOPIC_IDS } from '../shared/pbq/topics';
import type { Artifact, PbqTemplate } from '../shared/pbq/types';
import { parseClf, parseIso } from '../shared/pbq/engines/time';

export const SEEDS = Math.max(5, Number(process.env.PBQ_SEEDS ?? 300) || 300);

export async function allTemplates(): Promise<PbqTemplate[]> {
  const mods = await Promise.all(TOPIC_IDS.map((t) => TOPIC_LOADERS[t]()));
  return mods.flatMap((m) => m.templates);
}

const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
/** First timestamp in a line (ISO with or without offset, CLF, syslog), as epoch ms; syslog assumes 2025. */
export function lineTime(l: string): number | null {
  let m = /(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})?)/.exec(l);
  if (m) return parseIso(m[1]);
  m = /\[(\d{2}\/[A-Z][a-z]{2}\/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]/.exec(l);
  if (m) return parseClf(m[1]);
  m = /^([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) /.exec(l);
  if (m && MON.includes(m[1])) return Date.UTC(2025, MON.indexOf(m[1]), +m[2], +m[3], +m[4], +m[5]);
  return null;
}

export function timeOrderProblems(a: Artifact): string[] {
  if (a.ordered === false || (a.kind !== 'log' && a.kind !== 'table')) return [];
  const times = a.lines.map(lineTime).filter((t): t is number => t !== null);
  const p: string[] = [];
  for (let i = 1; i < times.length; i++) if (times[i] < times[i - 1]) { p.push(`exhibit ${a.id} out of time order at timestamp ${i + 1}`); break; }
  return p;
}
