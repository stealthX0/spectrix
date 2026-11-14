/** Evidence source names and how far each one is trusted (pure). */
import type { Reliability } from '../phishing/types';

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
} as const;

const rate = (level: Reliability, keys: (keyof typeof SRC)[]): [string, Reliability][] => keys.map((k) => [SRC[k], level]);

export const SOURCE_RELIABILITY: Record<string, Reliability> = Object.fromEntries([
  ...rate('high', ['dns', 'trace', 'rdap', 'apilayer', 'ctlogs', 'crtsh', 'ripestat', 'urlhaus', 'threatfox', 'malwarebazaar', 'attack', 'spectrix']),
  ...rate('medium', ['virustotal', 'urlscan', 'shodan', 'pulsedive', 'ipapiis', 'ipwhois', 'ipapico', 'hybrid', 'ipqs', 'usercheck', 'message', 'otxPdns']),
  ...rate('low', ['otxPulse']),
]);

/** Exact lookup; an unknown source is rated low. */
export function reliabilityOf(source: string): Reliability {
  return Object.hasOwn(SOURCE_RELIABILITY, source) ? SOURCE_RELIABILITY[source] : 'low';
}
