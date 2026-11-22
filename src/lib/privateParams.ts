/**
 * Lookup inputs (IPs, domains, URLs, hashes…) never go in the address bar. Pages still build routes such as
 * `/ip?q=8.8.8.8`; the router splits them so the indicator travels in `history.state` and the visible URL is
 * just `/ip`. A pasted or shared `/ip?q=8.8.8.8` therefore runs nothing: the input has to be typed into the form.
 *
 * Pure (no DOM) so it can be unit-tested.
 */

/** Pages whose query values are analyst input. Other pages (e.g. /resources browsing) keep their query strings. */
const PRIVATE_PATHS = new Set(['/ip', '/domain', '/url', '/sandbox', '/dns', '/email', '/file', '/network', '/utilities', '/investigate']);

/** View options that reveal nothing about the indicator, so they may stay visible. */
const PUBLIC_KEYS = new Set(['tab', 'type', 'resolver', 'mode', 'scheme', 'samples']);

const norm = (pathname: string) => pathname.replace(/\/+$/, '') || '/';

export const isPrivatePath = (pathname: string): boolean => PRIVATE_PATHS.has(norm(pathname));

/** Splits a route into the URL safe to show and the values that must stay out of it. */
export function splitRoute(to: string): { url: string; hidden: Record<string, string> } {
  const u = new URL(to, 'http://x');
  const hidden: Record<string, string> = {};
  if (isPrivatePath(u.pathname)) {
    for (const [k, v] of [...u.searchParams]) {
      if (PUBLIC_KEYS.has(k)) continue;
      hidden[k] = v;
      u.searchParams.delete(k);
    }
  }
  return { url: u.pathname + u.search + u.hash, hidden };
}

/** The href to render for an in-app link: no indicator in the status bar, and opening it in a new tab runs nothing. */
export const publicHref = (to: string): string => splitRoute(to).url;

/** Reads the hidden values back out of `history.state`, ignoring anything malformed. */
export function hiddenFromState(state: unknown): Record<string, string> {
  const p = state && typeof state === 'object' ? (state as { p?: unknown }).p : undefined;
  if (!p || typeof p !== 'object') return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(p)) if (typeof v === 'string') out[k] = v;
  return out;
}
