/**
 * Light / dark theme. The choice lives on <html data-theme> (all colours are CSS variables in src/index.css) and in
 * localStorage; public/theme-init.js applies it before first paint, so there is no flash of the other theme. With no
 * saved choice the system preference decides, and follows it if it changes.
 */
import { useSyncExternalStore } from 'react';

export type Theme = 'light' | 'dark';
export const THEME_KEY = 'spectrix.theme';
const EVENT = 'spectrix:theme';

const systemTheme = (): Theme => (typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'light' : 'dark');

function saved(): Theme | null {
  try {
    const v = window.localStorage.getItem(THEME_KEY);
    return v === 'light' || v === 'dark' ? v : null;
  } catch {
    return null;
  }
}

export const getTheme = (): Theme => (typeof document !== 'undefined' && document.documentElement.dataset.theme === 'light' ? 'light' : 'dark');

function apply(t: Theme) {
  document.documentElement.dataset.theme = t;
  document.querySelector('meta[name="color-scheme"]')?.setAttribute('content', t);
  window.dispatchEvent(new Event(EVENT));
}

/** Sets and remembers the theme. */
export function setTheme(t: Theme) {
  try { window.localStorage.setItem(THEME_KEY, t); } catch { /* private mode: the choice lasts this page only */ }
  apply(t);
}

/** Keeps following the system theme while the user has not chosen one; picks up a choice made in another tab. */
export function watchSystemTheme(): () => void {
  const mq = window.matchMedia?.('(prefers-color-scheme: light)');
  const onSystem = () => { if (!saved()) apply(systemTheme()); };
  const onStorage = (e: StorageEvent) => { if (e.key === THEME_KEY) apply(saved() ?? systemTheme()); };
  mq?.addEventListener?.('change', onSystem);
  window.addEventListener('storage', onStorage);
  return () => { mq?.removeEventListener?.('change', onSystem); window.removeEventListener('storage', onStorage); };
}

const subscribe = (cb: () => void) => { window.addEventListener(EVENT, cb); return () => window.removeEventListener(EVENT, cb); };

/** The current theme, re-rendering when it changes. */
export const useTheme = (): Theme => useSyncExternalStore(subscribe, getTheme, () => 'dark');

/** A theme colour token's current value, e.g. cssColor('fg') for --color-fg (for canvas libraries that need literal colours). */
export const cssColor = (token: string, fallback = '#888888') =>
  (typeof document !== 'undefined' && getComputedStyle(document.documentElement).getPropertyValue(`--color-${token}`).trim()) || fallback;
