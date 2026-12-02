/** Static template manifest (no template code): landing counts, versions, chains. A test checks it matches the templates. */
import type { TopicId } from './types';

export interface ManifestEntry { id: string; version: number; topic: TopicId; name: string; concepts: string[]; provides: string[]; accepts: string[]; mixable: boolean }

export const MANIFEST: readonly ManifestEntry[] = [
  { id: 'vuln-triage', version: 1, topic: 'vuln', name: 'Scanner findings triage with asset context', concepts: ['risk-prioritization', 'vuln-false-positive', 'cvss-base', 'compensating-control'], provides: ['vuln-host'], accepts: [], mixable: false },
  { id: 'fw-rules', version: 1, topic: 'firewall', name: 'First-match rule analysis, fix and containment', concepts: ['firewall-rule-order', 'least-privilege-rules', 'segmentation'], provides: ['containment'], accepts: ['compromised-host', 'attacker-ip'], mixable: true },
  { id: 'phish-headers', version: 1, topic: 'phishing', name: 'Header analysis and campaign scoping', concepts: ['received-chain', 'email-auth', 'phish-scope', 'ir-lifecycle'], provides: ['phish-credentials', 'compromised-account'], accepts: [], mixable: true },
  { id: 'recon-nmap', version: 1, topic: 'recon', name: 'Nmap scan versus approved baseline', concepts: ['nmap-reading', 'insecure-protocols', 'rogue-service', 'vuln-false-positive'], provides: ['host-inventory'], accepts: [], mixable: false },
  { id: 'web-attacks', version: 1, topic: 'webapp', name: 'Injection, XSS and traversal in access logs', concepts: ['web-status-size', 'sqli', 'traversal', 'xss', 'compensating-control', 'false-positive-triage'], provides: ['attacker-ip'], accepts: [], mixable: false },
  { id: 'win-ps', version: 1, topic: 'windows', name: 'Encoded PowerShell, persistence and lateral movement', concepts: ['encoded-powershell', 'persistence', 'ioc-extraction', 'lateral-movement', 'time-normalization', 'log-correlation', 'containment-vs-eradication', 'account-manipulation'], provides: ['compromised-host'], accepts: ['phish-credentials', 'compromised-account'], mixable: true },
  { id: 'intel-attack', version: 1, topic: 'intel', name: 'ATT&CK, Kill Chain, Diamond Model and IOC matching', concepts: ['attack-mapping', 'kill-chain', 'diamond-model', 'ioc-matching', 'alert-priority'], provides: [], accepts: ['compromised-host'], mixable: true },
  { id: 'malware-sandbox', version: 1, topic: 'malware', name: 'Sandbox report: type, IOCs and hunt', concepts: ['malware-type', 'ioc-extraction', 'ioc-matching', 'persistence', 'exfiltration', 'beaconing', 'containment-vs-eradication'], provides: ['compromised-host'], accepts: ['phish-credentials'], mixable: true },
  { id: 'ir-p0', version: 1, topic: 'ir', name: 'Patient Zero, sequencing, volatility and custody', concepts: ['patient-zero', 'time-normalization', 'containment-vs-eradication', 'ir-lifecycle', 'order-of-volatility', 'chain-of-custody'], provides: [], accepts: ['compromised-host', 'compromised-account'], mixable: true },
  { id: 'siem-auth', version: 1, topic: 'siem', name: 'Brute force or password spray, then success', concepts: ['brute-force-success', 'password-spray', 'false-positive-triage', 'log-correlation', 'time-normalization', 'alert-priority'], provides: ['compromised-account', 'attacker-ip'], accepts: ['phish-credentials'], mixable: true },
];
