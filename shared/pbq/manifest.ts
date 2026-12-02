/** Static template manifest (no template code): landing counts, versions, chains. A test checks it matches the templates. */
import type { TopicId } from './types';

export interface ManifestEntry { id: string; version: number; topic: TopicId; name: string; concepts: string[]; provides: string[]; accepts: string[]; mixable: boolean }

export const MANIFEST: readonly ManifestEntry[] = [
  { id: 'vuln-triage', version: 1, topic: 'vuln', name: 'Scanner findings triage with asset context', concepts: ['risk-prioritization', 'vuln-false-positive', 'cvss-base', 'compensating-control'], provides: ['vuln-host'], accepts: [], mixable: false },
  { id: 'siem-auth', version: 1, topic: 'siem', name: 'Brute force or password spray, then success', concepts: ['brute-force-success', 'password-spray', 'false-positive-triage', 'log-correlation', 'time-normalization', 'alert-priority'], provides: ['compromised-account', 'attacker-ip'], accepts: ['phish-credentials'], mixable: true },
];
