/** Upstream tag lists (pure). */

/**
 * Tags written by a third party (URLhaus, MalwareBazaar). A tag shaped like an attribution claim (`actor?:…`, `campaign?:…`)
 * is dropped: only `applyAttribution` writes those, and it reads them back as claims.
 */
export function upstreamTags(tags: readonly unknown[] | null | undefined): string[] {
  return (Array.isArray(tags) ? tags : []).filter((t): t is string => typeof t === 'string' && !/^(actor|campaign)\?:/i.test(t.trim()));
}
