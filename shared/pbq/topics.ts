import type { DomainName, TopicId } from './types';

export interface TopicInfo { id: TopicId; n: number; name: string; short: string; domain: DomainName }

export const TOPICS: readonly TopicInfo[] = [
  { id: 'siem', n: 1, name: 'SIEM & Log Correlation', short: 'SIEM', domain: 'Security Operations' },
  { id: 'recon', n: 2, name: 'Network Reconnaissance & Security Analysis', short: 'Recon', domain: 'Security Operations' },
  { id: 'windows', n: 3, name: 'Windows, EDR & PowerShell Investigation', short: 'Windows/EDR', domain: 'Security Operations' },
  { id: 'vuln', n: 4, name: 'Vulnerability Triage & Prioritization', short: 'Vulnerability', domain: 'Vulnerability Management' },
  { id: 'intel', n: 5, name: 'Threat Intelligence & Framework Mapping', short: 'Threat intel', domain: 'Security Operations' },
  { id: 'ir', n: 6, name: 'Incident Response & Containment', short: 'IR', domain: 'Incident Response and Management' },
  { id: 'firewall', n: 7, name: 'Firewall Rules & Network Segmentation', short: 'Firewall', domain: 'Security Operations' },
  { id: 'malware', n: 8, name: 'Malware & IOC Analysis', short: 'Malware/IOC', domain: 'Security Operations' },
  { id: 'phishing', n: 9, name: 'Phishing & Email Investigation', short: 'Phishing', domain: 'Incident Response and Management' },
  { id: 'webapp', n: 10, name: 'Web Application Security', short: 'Web app', domain: 'Vulnerability Management' },
];

export const TOPIC_IDS: readonly TopicId[] = TOPICS.map((t) => t.id);
export const DOMAINS: readonly DomainName[] = ['Security Operations', 'Vulnerability Management', 'Incident Response and Management'];
export const isTopic = (s: unknown): s is TopicId => typeof s === 'string' && (TOPIC_IDS as readonly string[]).includes(s);
export const topicInfo = (id: TopicId): TopicInfo => TOPICS.find((t) => t.id === id) as TopicInfo;
export const ATTACK_ATTRIBUTION = 'MITRE ATT&CK® is a registered trademark of The MITRE Corporation. ATT&CK content © The MITRE Corporation, used under its terms of use.';
export const DISCLAIMER = 'Unofficial practice material, not affiliated with or endorsed by CompTIA. CompTIA and CySA+ are trademarks of CompTIA.';
