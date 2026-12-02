/**
 * Vulnerability prioritization rules (documented in docs/pbq-rules.md). Priority is computed, not authored: the key of
 * every ranking task is what `priorityScore` produces.
 */
export const VM_RULES = [
  { id: 'VM-1', text: 'A finding confirmed as a false positive (e.g. a credentialed check shows the fixed version) is not remediated; document and suppress it.' },
  { id: 'VM-2', text: 'Known exploitation in the wild on an internet-facing asset outranks everything else.' },
  { id: 'VM-3', text: 'Then exposure: internet-facing before internal before isolated.' },
  { id: 'VM-4', text: 'Then asset criticality: critical before high before low.' },
  { id: 'VM-5', text: 'Then the CVSS base score, highest first.' },
  { id: 'VM-6', text: 'When a patch cannot be applied yet, apply a compensating control (segmentation, WAF rule, disable the feature) and track it.' },
] as const;

export type Exposure = 'internet' | 'internal' | 'isolated';
export type Criticality = 'critical' | 'high' | 'low';
export interface FindingRisk { cvss: number; exploited: boolean; exposure: Exposure; criticality: Criticality; falsePositive: boolean }

const EXPO: Record<Exposure, number> = { internet: 2, internal: 1, isolated: 0 };
const CRIT: Record<Criticality, number> = { critical: 2, high: 1, low: 0 };

/** Lexicographic priority score; higher first. False positives sort last. */
export function priorityScore(f: FindingRisk): number {
  if (f.falsePositive) return -1;
  const kev = f.exploited && f.exposure === 'internet' ? 1 : 0;
  return kev * 1e6 + EXPO[f.exposure] * 1e4 + CRIT[f.criticality] * 1e2 + Math.round(f.cvss * 10) / 10;
}
