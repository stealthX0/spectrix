/**
 * What the File page does with VirusTotal for the file in hand. Pure (no React), so the rule is unit-tested:
 *  - VirusTotal has never seen the file: upload it (when the file is here and within the upload limit).
 *  - VirusTotal's last analysis is over a month old (or has no date): ask it to re-analyse its copy.
 *  - VirusTotal analysed it within the last month: use that result as it stands.
 */
import type { FileReputation } from '../../../shared/types';

/** VirusTotal results older than this are re-analysed. */
export const VT_STALE_MS = 30 * 86_400_000;

export type VtPlan =
  | { kind: 'upload' }
  | { kind: 'reanalyse'; lastAnalysis: string | null }
  | { kind: 'recent'; lastAnalysis: string }
  | { kind: 'too-big' }
  | { kind: 'no-file' }
  | { kind: 'unavailable'; why: string };

export function vtPlan(rep: FileReputation, file: { size: number } | null, maxUploadBytes: number, now: number): VtPlan {
  const step = rep.providers.find((p) => p.name.startsWith('VirusTotal'));
  const vt = rep.virustotal;
  if (!vt) return { kind: 'unavailable', why: step?.error ?? 'VirusTotal was not checked' };
  if (vt.observed) {
    const t = vt.lastAnalysis ? Date.parse(vt.lastAnalysis) : NaN;
    if (Number.isFinite(t) && now - t <= VT_STALE_MS) return { kind: 'recent', lastAnalysis: vt.lastAnalysis! };
    return { kind: 'reanalyse', lastAnalysis: vt.lastAnalysis };
  }
  if (!file) return { kind: 'no-file' };
  if (file.size > maxUploadBytes) return { kind: 'too-big' };
  return { kind: 'upload' };
}
