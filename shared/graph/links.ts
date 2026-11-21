/** Which evidence links the app may render as clickable (pure). */

/** The hosts the normalizers build links to. */
export const EVIDENCE_LINK_HOSTS: ReadonlySet<string> = new Set([
  'threatfox.abuse.ch',
  'urlhaus.abuse.ch',
  'bazaar.abuse.ch',
  'urlscan.io',
  'www.virustotal.com',
  'attack.mitre.org',
  'www.hybrid-analysis.com',
]);

/**
 * The link when it is an https URL on one of `EVIDENCE_LINK_HOSTS`, otherwise null. An imported file or an upstream
 * free-text field (ThreatFox's `reference`) can carry any URL; those are shown as defanged text, never as a link.
 */
export function trustedEvidenceLink(link: string | null): string | null {
  if (!link) return null;
  let u: URL;
  try {
    u = new URL(link);
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' || u.username || u.password || u.port) return null;
  return EVIDENCE_LINK_HOSTS.has(u.hostname.toLowerCase()) ? u.href : null;
}
