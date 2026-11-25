/**
 * Folds content findings into the existing findings / score / level model. Findings only add. A content finding can
 * replace the older static finding it explains (so one fact never scores twice), but nothing in the file, no claim
 * and no clean URL result, can lower a score, and the level is never "clean": the best level is "no findings".
 */
import { scoreFindings, type FileAnalysis, type Finding } from '../fileAnalysis';
import type { ContentFinding, ContentReport } from './types';

export const NOT_AN_ALL_CLEAR = 'No suspicious traits found is not an all-clear. This is automated triage of what could be read here; parts of a file can be unreadable, encrypted, truncated or cut off by a limit.';
const NO_FINDINGS_TITLE = 'No suspicious traits found by this static check';

export interface MergedAnalysis { findings: Finding[]; score: number; level: FileAnalysis['level']; contentFindings: ContentFinding[] }

/**
 * `extra` carries findings derived later from URL, capture and hash lookups. They raise the file's own level; a clean
 * lookup result adds nothing and takes nothing away.
 */
export function mergeContent(base: FileAnalysis, report: ContentReport | null, extra: ContentFinding[] = []): MergedAnalysis {
  if (!report && !extra.length) return { findings: base.findings, score: base.score, level: base.level, contentFindings: [] };
  const content = [...(report?.findings ?? []), ...extra];
  const replaced = new Set(content.flatMap((f) => f.supersedes ?? []));
  const contentRaises = content.some((f) => f.severity !== 'info');
  const kept = base.findings.filter((f) => !replaced.has(f.title) && !(contentRaises && f.title === NO_FINDINGS_TITLE));
  const findings: Finding[] = [...kept, ...content];
  if (report && !report.complete && !findings.some((f) => /Analysis incomplete/.test(f.title))) {
    findings.push({ severity: 'info', title: 'Analysis incomplete', detail: 'A limit was reached or some parts could not be opened. The result is partial and not an all-clear.' });
  }
  const { score, level } = scoreFindings(findings);
  return { findings, score, level, contentFindings: content };
}
