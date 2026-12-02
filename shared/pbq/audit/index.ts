/**
 * One entry point for every generated-PBQ check beyond schema validation, used by BOTH the runtime guard and the tests
 * (audit B5: the guard must not run a weaker subset): time order, cross-exhibit consistency, evidence support and data
 * realism.
 */
import type { GeneratedPbq } from '../types';
import { consistencyProblems, evidenceSupportProblems, giveawayOptionProblems, titleLeakProblems } from './consistency';
import { realismProblems } from './realism';
import { timeOrderProblems } from './timeOrder';

export function auditProblems(pbq: GeneratedPbq): string[] {
  return [
    ...pbq.artifacts.flatMap(timeOrderProblems),
    ...consistencyProblems(pbq),
    ...evidenceSupportProblems(pbq),
    ...giveawayOptionProblems(pbq),
    ...titleLeakProblems(pbq),
    ...realismProblems(pbq),
  ];
}

export { consistencyProblems, evidenceSupportProblems, giveawayOptionProblems, titleLeakProblems, realismProblems, timeOrderProblems };
