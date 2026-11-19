import { useEffect, useMemo, useRef, useSyncExternalStore, type AnchorHTMLAttributes, type MouseEvent, type ReactNode } from 'react';

import { matchPath } from './match';
import { hiddenFromState, isPrivatePath, publicHref, splitRoute } from './privateParams';
export { matchPath, publicHref };

/* A deliberately tiny History-API router: the app has ~10 flat routes and no nested layouts. */

const EVENT = 'tl:navigate';

function subscribe(cb: () => void) {
  window.addEventListener('popstate', cb);
  window.addEventListener(EVENT, cb);
  return () => {
    window.removeEventListener('popstate', cb);
    window.removeEventListener(EVENT, cb);
  };
}
/** Separates the visible URL from the hidden lookup values in a snapshot key (never appears in a URL). */
const SEP = '\u0000';
const keyFor = (url: string, hidden: Record<string, string>) => (Object.keys(hidden).length ? url + SEP + new URLSearchParams(hidden).toString() : url);
const snapshot = () => keyFor(window.location.pathname + window.location.search, hiddenFromState(window.history.state));

/**
 * A lookup only ever runs from the form. Whenever the page loads fresh (a pasted or shared /ip?q=8.8.8.8 link, a
 * refresh, or coming back to the tab from another site), drop the input from both the address bar and the saved
 * history state before the app first renders, so the page opens with an empty form and sends nothing.
 * history.state survives a reload, which is why it is cleared here too. Call once at startup.
 */
export function stripPrivateParams() {
  const { pathname, search, hash } = window.location;
  if (!isPrivatePath(pathname)) return;
  const { url, hidden } = splitRoute(pathname + search + hash);
  const saved = hiddenFromState(window.history.state);
  if (Object.keys(hidden).length || Object.keys(saved).length) window.history.replaceState(null, '', url);
}

export function navigate(to: string, opts: { replace?: boolean } = {}) {
  const { url, hidden } = splitRoute(to);
  if (keyFor(url, hidden) === snapshot()) return;
  const samePath = new URL(url, window.location.origin).pathname === window.location.pathname;
  // Lookup inputs ride in history.state, so in-app back/forward still work but the address bar never shows them (a reload clears them: stripPrivateParams).
  window.history[opts.replace ? 'replaceState' : 'pushState'](Object.keys(hidden).length ? { p: hidden } : null, '', url);
  window.dispatchEvent(new Event(EVENT));
  if (!samePath) window.scrollTo(0, 0);
}

export function useLocation() {
  const key = useSyncExternalStore(subscribe, snapshot, () => '/');
  return useMemo(() => {
    const [url, hidden = ''] = key.split(SEP);
    const u = new URL(url, 'http://x');
    for (const [k, v] of new URLSearchParams(hidden)) u.searchParams.set(k, v);
    // `search` is the visible query only; `params` also carries the hidden lookup values.
    return { pathname: u.pathname, search: new URL(url, 'http://x').search, params: u.searchParams, key };
  }, [key]);
}

/** Read/write one route value. On lookup pages it is kept out of the address bar (see privateParams.ts). */
export function useQueryParam(name: string): [string, (v: string | null, replace?: boolean) => void] {
  const { params, pathname } = useLocation();
  const value = params.get(name) ?? '';
  const set = (v: string | null, replace = false) => {
    const next = new URLSearchParams(params);
    if (v === null || v === '') next.delete(name);
    else next.set(name, v);
    const qs = next.toString();
    navigate(pathname + (qs ? `?${qs}` : ''), { replace });
  };
  return [value, set];
}

export function Link({ to, onClick, children, ...rest }: { to: string; children?: ReactNode } & Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'>) {
  const handle = (e: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(e);
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || rest.target === '_blank') return;
    e.preventDefault();
    navigate(to);
  };
  return (
    <a href={publicHref(to)} onClick={handle} {...rest}>
      {children}
    </a>
  );
}

export interface RouteDef { path: string; render: (params: Record<string, string>) => ReactNode }

export function Routes({ routes, fallback }: { routes: RouteDef[]; fallback: ReactNode }) {
  const { pathname } = useLocation();
  // Move focus to <main> after client-side navigation (screen readers/keyboard users), but not on first load.
  const first = useRef(true);
  useEffect(() => {
    if (first.current) { first.current = false; return; }
    document.getElementById('main')?.focus({ preventScroll: true });
  }, [pathname]);
  for (const r of routes) {
    const params = matchPath(r.path, pathname);
    if (params) return <>{r.render(params)}</>;
  }
  return <>{fallback}</>;
}
