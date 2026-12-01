/**
 * What the File page does with VirusTotal for the file in hand. Pure (no React), so the rule is unit-tested:
 *  - VirusTotal already has a file with this hash: its existing result is used, however old, and nothing is sent.
 *  - VirusTotal has never seen the hash: the file is uploaded for a fresh scan (when it is here and within the limit).
 */
import type { FileReputation } from '../../../shared/types';

export type VtPlan =
  | { kind: 'upload' }
  | { kind: 'known'; lastAnalysis: string | null }
  | { kind: 'too-big' }
  | { kind: 'no-file' }
  | { kind: 'unavailable'; why: string };

export function vtPlan(rep: FileReputation, file: { size: number } | null, maxUploadBytes: number): VtPlan {
  const step = rep.providers.find((p) => p.name.startsWith('VirusTotal'));
  const vt = rep.virustotal;
  if (!vt) return { kind: 'unavailable', why: step?.error ?? 'VirusTotal was not checked' };
  if (vt.observed) return { kind: 'known', lastAnalysis: vt.lastAnalysis };
  if (!file) return { kind: 'no-file' };
  if (file.size > maxUploadBytes) return { kind: 'too-big' };
  return { kind: 'upload' };
}
