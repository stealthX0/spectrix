/**
 * Vulnerability prioritization rules (documented in docs/pbq-rules.md). Priority is computed, not authored: the key of
 * every ranking task is what `priorityScore` produces.
 */
export const VM_RULES = [
  { id: 'VM-1', text: 'A finding confirmed as a false positive (e.g. a credentialed check shows the fixed version) is not remediated; document and suppress it.' },
  { id: 'VM-2', text: 'Known exploitation in the wild on an internet-facing asset outranks everything else.' },
  { id: 'VM-3', text: 'Then exposure: internet-facing before internal before isolated; at the same exposure, known exploitation in the wild (e.g. CISA KEV) comes first.' },
  { id: 'VM-4', text: 'Then asset criticality: critical before high before low.' },
  { id: 'VM-5', text: 'Then the CVSS base score, highest first.' },
  { id: 'VM-6', text: 'When a patch cannot be applied yet, apply a compensating control (segmentation, WAF rule, disable the feature) and track it.' },
  { id: 'VM-7', text: 'Never edit scanner results to hide a finding: the score describes the vulnerability, and exceptions need documented approval.' },
  { id: 'VM-8', text: 'Doing nothing until the next scan leaves a known risk open; accepting risk requires a documented, approved exception, not silence.' },
] as const;

export type InterimAction = 'compensate' | 'rescore' | 'wait' | 'accept-silent';
/** The one acceptable interim action when a patch cannot be applied yet; the others violate VM-6/7/8. */
export function interimVerdict(ids: readonly InterimAction[]): { best: InterimAction | null; violations: Partial<Record<InterimAction, string>> } {
  const violations: Partial<Record<InterimAction, string>> = {};
  for (const id of ids) {
    if (id === 'rescore') violations[id] = 'VM-7';
    else if (id === 'wait') violations[id] = 'VM-8';
    else if (id === 'accept-silent') violations[id] = 'VM-6';
  }
  const ok = ids.filter((i) => !violations[i]);
  return { best: ok.length === 1 ? ok[0] : null, violations };
}

export type Exposure = 'internet' | 'internal' | 'isolated';
export type Criticality = 'critical' | 'high' | 'low';
export interface FindingRisk { cvss: number; exploited: boolean; exposure: Exposure; criticality: Criticality; falsePositive: boolean }

const EXPO: Record<Exposure, number> = { internet: 2, internal: 1, isolated: 0 };
const CRIT: Record<Criticality, number> = { critical: 2, high: 1, low: 0 };

/** Lexicographic priority score; higher first. False positives sort last. */
export function priorityScore(f: FindingRisk): number {
  if (f.falsePositive) return -1;
  const kev = f.exploited && f.exposure === 'internet' ? 1 : 0;
  return kev * 1e8 + EXPO[f.exposure] * 1e6 + (f.exploited ? 1 : 0) * 1e4 + CRIT[f.criticality] * 1e2 + Math.round(f.cvss * 10) / 10;
}

/** Reads an interim-action option's wording as an InterimAction (see classifyAction in rules/ir.ts for the idea). */
const INTERIM_WORDING: readonly [RegExp, InterimAction][] = [
  [/^lower\b.*score/i, 'rescore'],
  [/(accepted and close|close \S+ as .*without approval|without an exception record)/i, 'accept-silent'],
  [/^leave\b.*(open|until)/i, 'wait'],
  [/^(restrict network access|waf virtual patch|disable the|isolate)/i, 'compensate'],
];

export function classifyInterim(text: string): InterimAction | null {
  for (const [re, id] of INTERIM_WORDING) if (re.test(text.trim())) return id;
  return null;
}
