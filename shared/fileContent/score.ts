/**
 * Folds content findings into the existing findings / score / level model. Findings only add. A content finding can
 * replace the older static finding it explains (so one fact never scores twice), but nothing in the file, no claim
 * and no clean URL result, can lower a score, and the level is never "clean": the best level is "no findings".
 */
import { scoreFindings, type FileAnalysis, type Finding, type Severity } from '../fileAnalysis';
import type { ContentFinding, ContentReport } from './types';

export const NOT_AN_ALL_CLEAR = 'No suspicious traits found is not an all-clear. This is automated triage of what could be read here; parts of a file can be unreadable, encrypted, truncated or cut off by a limit.';
const NO_FINDINGS_TITLE = 'No suspicious traits found by this static check';
const RANK: Record<Severity, number> = { high: 3, medium: 2, low: 1, info: 0 };

/** True when a `supersedes` entry names this static title. "*" stands for a run of characters (a count in the title). */
export function supersedesTitle(pattern: string, title: string): boolean {
  if (!pattern.includes('*')) return pattern === title;
  const [head, ...rest] = pattern.split('*');
  const tail = rest.pop() ?? '';
  return title.startsWith(head) && title.endsWith(tail) && title.length >= head.length + tail.length;
}

/** How a content analysis ended when it produced no report. */
export type ContentStop = 'timeout' | 'failed' | 'cancelled' | 'unavailable';

export interface MergedAnalysis { findings: Finding[]; score: number; level: FileAnalysis['level']; contentFindings: ContentFinding[] }

/** The finding for an analysis that did not finish. A file that stalls or crashes the analysis is itself suspicious. */
export function stoppedFinding(stop: ContentStop): ContentFinding {
  // the worker never loaded: nothing about the file is involved, so this is a visible gap, not a sign of evasion
  if (stop === 'unavailable') return { rule: 'completeness', severity: 'info', title: 'Content analysis did not run', detail: 'The analysis could not start in this browser (its worker did not load), so the inside of this file was not read. Reload the page and analyse the file again. The result is partial and not an all-clear.' };
  if (stop === 'cancelled') return { rule: 'completeness', severity: 'info', title: 'Content analysis was cancelled', detail: 'Nothing about the inside of this file is known from this step. The result is partial and not an all-clear.' };
  return {
    rule: 'completeness', severity: 'medium', title: 'Content analysis could not finish (possible evasion)',
    detail: stop === 'timeout'
      ? 'Reading the inside of the file hit the hard time limit. Hostile files are built to stall analysis tools, so nothing about its content is known and the file is treated as suspicious.'
      : 'Reading the inside of the file failed. Malformed files are built to crash analysis tools, so nothing about its content is known and the file is treated as suspicious.',
  };
}

/**
 * `extra` carries findings derived later from URL, capture and hash lookups. They raise the file's own level; a clean
 * lookup result adds nothing and takes nothing away. `stopped` says the analysis timed out, failed or was cancelled.
 */
export function mergeContent(base: FileAnalysis, report: ContentReport | null, extra: ContentFinding[] = [], stopped: ContentStop | null = null): MergedAnalysis {
  const raw = [...(report?.findings ?? []), ...extra, ...(!report && stopped ? [stoppedFinding(stopped)] : [])];
  if (!raw.length && !report) return { findings: base.findings, score: base.score, level: base.level, contentFindings: [] };
  // copies: a replacement may be raised to the severity of the static finding it replaces, never the other way round
  const content: ContentFinding[] = raw.map((f) => ({ ...f }));
  const kept: Finding[] = [];
  const contentRaises = content.some((f) => f.severity !== 'info');
  for (const b of base.findings) {
    if (contentRaises && b.title === NO_FINDINGS_TITLE) continue;
    const by = content.filter((f) => f.supersedes?.some((t) => supersedesTitle(t, b.title)));
    if (!by.length) { kept.push(b); continue; }
    const best = by.reduce((a, f) => (RANK[f.severity] > RANK[a.severity] ? f : a), by[0]);
    if (RANK[best.severity] < RANK[b.severity]) best.severity = b.severity;
  }
  const findings: Finding[] = [...kept, ...content];
  if (report && !report.complete && !findings.some((f) => /Analysis incomplete/.test(f.title))) {
    findings.push({ severity: 'info', title: 'Analysis incomplete', detail: 'A limit was reached or some parts could not be opened. The result is partial and not an all-clear.' });
  }
  const { score, level } = scoreFindings(findings);
  return { findings, score, level, contentFindings: content };
}
