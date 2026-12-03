/** Time-order check for log and table exhibits (shared by the runtime guard and the tests). */
import { parseClf, parseIso } from '../engines/time';
import type { Artifact } from '../types';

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
  for (let i = 1; i < times.length; i++) if (times[i] < times[i - 1]) return [`exhibit ${a.id} out of time order at timestamp ${i + 1}`];
  return [];
}
