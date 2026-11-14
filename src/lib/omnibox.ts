import { detectInput, parseEmail, type InputKind } from '../../shared/domain';
import { detectSeed } from '../../shared/graph/plan';

export interface Route { to: string; kind: InputKind; label: string }

/** Words that mean "I want to investigate a suspicious email", not "search the resource directory". */
const PHISHING_WORDS = /^(phish(?:ing)?|e-?mail investigation|suspicious e-?mail|investigate (?:an? )?e-?mail)\b/i;

/** Decides which tool page a pasted value belongs to. Pure so it can be unit-tested. */
export function routeFor(raw: string): Route | null {
  const { kind, value } = detectInput(raw);
  if (!value) return null;
  const enc = encodeURIComponent;
  if (kind === 'text' && PHISHING_WORDS.test(value.trim())) return { to: '/phishing', kind: 'text', label: 'Phishing Investigation' };
  switch (kind) {
    case 'ipv4':
    case 'ipv6':
      return { to: `/ip?q=${enc(value)}`, kind, label: 'IP lookup' };
    case 'domain':
      return { to: `/domain?q=${enc(value)}`, kind, label: 'Domain intelligence' };
    case 'url':
      // a full link is checked as a link (threat feeds, heuristics); the domain/HTTP tools stay reachable from the sidebar
      return { to: `/url?q=${enc(value)}`, kind, label: 'URL intelligence' };
    case 'email': {
      const e = parseEmail(value);
      return e ? { to: `/email?q=${enc(e.domain)}`, kind, label: `Email auth for ${e.domain}` } : null;
    }
    case 'hash':
      return { to: `/file?hash=${enc(value.toLowerCase())}`, kind, label: 'File hash reputation' };
    case 'cve':
      return { to: `/resources?q=${enc('cve')}`, kind, label: 'CVE resources' };
    case 'asn':
      return { to: `/resources?q=${enc('asn bgp')}`, kind, label: 'ASN / BGP resources' };
    default:
      return { to: `/resources?q=${enc(value)}`, kind: 'text', label: 'Search resource directory' };
  }
}

/** Second omnibox action: open the value in the investigation graph. Null when it is not a usable seed. */
export function investigateRouteFor(raw: string): Route | null {
  const seed = detectSeed(raw);
  if (!seed) return null;
  return { to: `/investigate?q=${encodeURIComponent(seed.value)}`, kind: detectInput(raw).kind, label: 'Investigation graph' };
}
