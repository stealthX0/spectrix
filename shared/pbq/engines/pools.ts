/** Weighted, neutral name pools. No giveaway words (tests scan these pools and every artifact). */
import type { Rng } from '../rng';

export const DEPTS = ['FIN', 'HR', 'ENG', 'OPS', 'MKT', 'LEG', 'SAL', 'IT', 'PAY', 'RND'];
export const FIRST = ['amara', 'ben', 'chen', 'dana', 'elif', 'farid', 'grace', 'hiro', 'ines', 'jonas', 'kofi', 'lena', 'mateo', 'nadia', 'omar', 'priya', 'quinn', 'rosa', 'sam', 'tariq', 'uma', 'viktor', 'wen', 'yusuf', 'zoe'];
export const LAST = ['okafor', 'lindqvist', 'moreau', 'tanaka', 'silva', 'kowalski', 'haddad', 'nguyen', 'brennan', 'castillo', 'adeyemi', 'novak', 'rahman', 'ferreira', 'olsen', 'petrov', 'mensah', 'duarte', 'ibrahim', 'keller'];
export const SERVICE_ACCOUNTS = ['svc_backup', 'svc_sql', 'svc_sccm', 'svc_web', 'svc_scan', 'svc_print'];
export const ORGS: readonly (readonly [string, string, string])[] = [
  // [org name, industry, domain]
  ['Northwind Health', 'healthcare', 'northwind-health.example'],
  ['Calder Freight', 'logistics', 'calderfreight.example'],
  ['Brightwater Credit Union', 'finance', 'brightwater-cu.example'],
  ['Hollis Manufacturing', 'manufacturing', 'hollis-mfg.example'],
  ['Meridian Retail Group', 'retail', 'meridianretail.example'],
  ['Larkspur County Services', 'public sector', 'larkspur-county.example'],
  ['Arcadia Software', 'technology', 'arcadiasoft.example'],
  ['Pinecrest University', 'education', 'pinecrest-edu.example'],
];
/**
 * Domain pools. Attacker and ordinary two-word names are generated from the same vocabulary and the same reserved
 * suffixes (.test, .invalid, .example) and split alternately, so neither the naming style, the suffix nor a short list
 * to memorise identifies the malicious one: only the evidence does. Attacker domains are registrable two-label names (a
 * subdomain of example.net would belong to example.net, which matters for DNS grouping and registered-domain questions).
 */
const DW1 = ['cdn', 'secure', 'files', 'login', 'mail', 'docs', 'sync', 'acct', 'statics', 'api', 'portal', 'update', 'cloud', 'share', 'auth', 'media', 'assets', 'data', 'pay', 'help'];
const DW2 = ['update', 'docs', 'share', 'portal', 'relay', 'review', 'service', 'verify', 'host', 'metrics', 'hub', 'box', 'link', 'drive', 'center', 'store', 'check', 'desk'];
const DSUF = ['test', 'invalid', 'example'];
const TWO_WORD = DW1.flatMap((a) => DW2.filter((b) => b !== a).map((b) => `${a}-${b}`)).map((n, i) => `${n}.${DSUF[i % 3]}`);
export const EXT_DOMAINS: readonly string[] = TWO_WORD.filter((_, i) => i % 2 === 0);
export const BENIGN_DOMAINS: readonly string[] = [
  ...['www', 'update', 'cdn', 'time', 'login', 'api', 'static', 'portal', 'mail', 'docs'].map((w, i) => `${w}.example.${['com', 'net', 'org'][i % 3]}`),
  ...TWO_WORD.filter((_, i) => i % 2 === 1),
];
export const DOC_NETS = ['192.0.2', '198.51.100', '203.0.113'];
export const PRIVATE_NETS = ['10.10.20', '10.20.30', '10.40.12', '172.16.8', '172.20.4', '192.168.50', '10.60.5', '172.18.22'];

export function workstation(rng: Rng, dept?: string): string { return `WS-${dept ?? rng.pick(DEPTS)}-${String(rng.int(1, 120)).padStart(3, '0')}`; }
export function server(rng: Rng, role: string): string { return `SRV-${role}-${String(rng.int(1, 12)).padStart(2, '0')}`; }
export function username(rng: Rng): string { return `${rng.pick(FIRST)}.${rng.pick(LAST)}`; }
export function publicIp(rng: Rng, net?: string): string { return `${net ?? rng.pick(DOC_NETS)}.${rng.int(2, 254)}`; }
export function privateIp(net: string, rng: Rng): string { return `${net}.${rng.int(10, 250)}`; }

/** n distinct values from a generator. */
export function distinct<T>(n: number, gen: () => T, key: (t: T) => string = String): T[] {
  const out: T[] = [];
  const seen = new Set<string>();
  for (let guard = 0; out.length < n && guard < n * 50; guard++) {
    const v = gen();
    const k = key(v);
    if (!seen.has(k)) { seen.add(k); out.push(v); }
  }
  if (out.length < n) throw new Error('distinct: pool too small');
  return out;
}

/** Fictional hex hash of a given length, derived from the rng (marked fictional by construction: not a real file). */
export function fakeHash(rng: Rng, len: 32 | 40 | 64): string {
  let s = '';
  while (s.length < len) s += rng.int(0, 0xffff).toString(16).padStart(4, '0');
  return s.slice(0, len);
}

export const GIVEAWAY_WORDS = ['malware', 'evil', 'hack', 'attacker', 'victim', 'pwn', 'backdoor', 'malicious', 'virus', 'trojan', 'exploit', 'payload', 'badguy', 'compromised', 'infected', 'phish'];
