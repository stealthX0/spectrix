/** Evidence source names and how far each one is trusted (pure). */
import type { Reliability } from '../phishing/types';
import type { EntityType } from './types';

export const SRC = {
  dns: 'DNS',
  trace: 'Redirect trace',
  rdap: 'RDAP',
  apilayer: 'APILayer WHOIS',
  ctlogs: 'ctlogs.dev',
  crtsh: 'crt.sh',
  ripestat: 'RIPEstat',
  urlhaus: 'URLhaus',
  threatfox: 'ThreatFox',
  malwarebazaar: 'MalwareBazaar',
  attack: 'MITRE ATT&CK',
  spectrix: 'Spectrix',
  virustotal: 'VirusTotal',
  urlscan: 'urlscan.io',
  shodan: 'Shodan InternetDB',
  pulsedive: 'Pulsedive',
  ipapiis: 'ipapi.is',
  ipwhois: 'ipwho.is',
  ipapico: 'ipapi.co',
  hybrid: 'Hybrid Analysis',
  ipqs: 'IPQualityScore',
  usercheck: 'UserCheck',
  message: 'Submitted message',
  otxPdns: 'OTX passive DNS',
  otxPulse: 'OTX pulses',
  /** Rendered-page capture in a Browserless browser (what the remote browser saw; a page can cloak). */
  sandbox: 'Sandbox capture',
  /** Local static analysis of a file's content in the browser: what the bytes contain, not a verdict. */
  fileContent: 'File content analysis',
} as const;

const rate = (level: Reliability, keys: (keyof typeof SRC)[]): [string, Reliability][] => keys.map((k) => [SRC[k], level]);

export const SOURCE_RELIABILITY: Record<string, Reliability> = Object.fromEntries([
  ...rate('high', ['dns', 'trace', 'rdap', 'apilayer', 'ctlogs', 'crtsh', 'ripestat', 'urlhaus', 'threatfox', 'malwarebazaar', 'attack', 'spectrix']),
  ...rate('medium', ['virustotal', 'urlscan', 'shodan', 'pulsedive', 'ipapiis', 'ipwhois', 'ipapico', 'hybrid', 'ipqs', 'usercheck', 'message', 'otxPdns', 'sandbox', 'fileContent']),
  ...rate('low', ['otxPulse']),
]);

/** Exact lookup; an unknown source is rated low. */
export function reliabilityOf(source: string): Reliability {
  return Object.hasOwn(SOURCE_RELIABILITY, source) ? SOURCE_RELIABILITY[source] : 'low';
}

/** One external source the pivot endpoint can query (`GET /api/graph/pivot`, one source per call). */
export interface PivotSource {
  id: string;
  /** Shown on the step and used as the provider name. */
  label: string;
  /** Entity types the source can be asked about. */
  types: EntityType[];
  /** Spends a scarce quota: planned only for a deep expand. */
  costly: boolean;
  /** The `SRC` string its evidence carries. */
  evidenceSource: string;
}

export const PIVOT_SOURCES: PivotSource[] = [
  { id: 'threatfox', label: 'ThreatFox (malware IOCs)', types: ['ip', 'domain', 'url', 'hash'], costly: false, evidenceSource: SRC.threatfox },
  { id: 'urlhaus', label: 'URLhaus (malware distribution)', types: ['ip', 'domain', 'url', 'hash'], costly: false, evidenceSource: SRC.urlhaus },
  { id: 'ripestat', label: 'RIPEstat (ASN holder and prefixes)', types: ['asn'], costly: false, evidenceSource: SRC.ripestat },
  { id: 'otx', label: 'OTX (passive DNS and pulses)', types: ['ip', 'domain'], costly: false, evidenceSource: SRC.otxPdns },
  { id: 'urlscan', label: 'urlscan.io (past scans)', types: ['ip', 'domain'], costly: false, evidenceSource: SRC.urlscan },
  // One VirusTotal relationship per call, on the small shared VirusTotal quota: deep expand only.
  { id: 'vt-resolutions', label: 'VirusTotal (passive DNS)', types: ['ip', 'domain'], costly: true, evidenceSource: SRC.virustotal },
  { id: 'vt-files', label: 'VirusTotal (communicating files)', types: ['ip', 'domain'], costly: true, evidenceSource: SRC.virustotal },
];
