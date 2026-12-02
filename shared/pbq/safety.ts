/** Safe-data checks: documentation/RFC1918 IPs, reserved domains, no giveaway names. Used by tests and the runtime guard. */
import { GIVEAWAY_WORDS } from './engines/pools';

const IPV4 = /(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.]*\d)/g;
const ALLOWED_SPECIAL = new Set(['0.0.0.0', '127.0.0.1', '255.255.255.255', '255.255.255.0', '255.255.0.0', '255.0.0.0']);

export function ipAllowed(ip: string): boolean {
  if (ALLOWED_SPECIAL.has(ip)) return true;
  const o = ip.split('.').map(Number);
  if (o.length !== 4 || o.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b, c] = o;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

export function findIps(text: string): string[] {
  return [...text.matchAll(IPV4)].map((m) => m[0]);
}

/** Any IPv6-looking token must be inside 2001:db8::/32. */
export function badIpv6(text: string): string[] {
  return [...text.matchAll(/\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b/gi)].map((m) => m[0])
    .filter((t) => (t.includes('::') || t.split(':').length >= 5 || /[a-f]/i.test(t)) && !/^\d{4}(:\d{2}){3}$/.test(t) && !/^2001:db8:/i.test(t));
}

/** Public TLDs flagged in generated text (file extensions such as .zip and .mov are left out: they match file names). */
const REAL_TLDS = ['com', 'net', 'org', 'io', 'ru', 'cn', 'info', 'biz', 'xyz', 'top', 'co', 'uk', 'de', 'us', 'me', 'cc', 'tk', 'online', 'site', 'app', 'dev', 'ly', 'su',
  'gov', 'edu', 'mil', 'int', 'ai', 'ca', 'au', 'in', 'jp', 'fr', 'nl', 'es', 'it', 'br', 'ir', 'kp', 'eu', 'ch', 'se', 'pl', 'tv', 'cloud', 'shop', 'live', 'club', 'store', 'tech'];
const ALLOWED_SUFFIX = /(^|\.)(example\.(com|net|org)|[a-z0-9-]+\.(test|example|invalid)|test|example|invalid)$/i;
// The TLD must end the name: \b alone would stop at a hyphen and read 'x.example.cloud-share.test' as ending in .cloud.
const DOMAIN = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})(?![\w-])/gi;

/** Domain-looking tokens with a real public TLD that are not example.com/.net/.org. */
export function badDomains(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(DOMAIN)) {
    const tld = m[1].toLowerCase();
    if (REAL_TLDS.includes(tld) && !ALLOWED_SUFFIX.test(m[0])) out.push(m[0]);
  }
  return out;
}

const FILE = /\b[\w-]+\.(exe|dll|ps1|bat|cmd|vbs|js|hta|lnk|iso|zip|docm|xlsm|scr|sys|msi|elf|sh)\b/gi;
const HOST = /\b(?:WS|SRV|LAP|VM|DC)-[A-Z0-9-]+\b/g;

export function giveawayNames(text: string): string[] {
  const names = [...text.matchAll(FILE), ...text.matchAll(HOST)].map((m) => m[0].toLowerCase());
  return names.filter((n) => GIVEAWAY_WORDS.some((w) => n.includes(w)));
}

export function safetyProblems(text: string): string[] {
  const p: string[] = [];
  for (const ip of findIps(text)) if (!ipAllowed(ip)) p.push(`IP outside safe ranges: ${ip}`);
  for (const d of badDomains(text)) p.push(`domain outside reserved names: ${d}`);
  for (const v6 of badIpv6(text)) p.push(`IPv6 outside 2001:db8::/32: ${v6}`);
  for (const g of giveawayNames(text)) p.push(`giveaway name: ${g}`);
  return p;
}
