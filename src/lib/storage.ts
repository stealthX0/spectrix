import { useCallback, useState } from 'react';

/** localStorage can throw (private mode, blocked cookies): every access is guarded. */
export function readJSON<T>(key: string, fallback: T): T {
  try {
    const raw = window.localStorage.getItem(key);
    return raw === null ? fallback : (JSON.parse(raw) as T);
  } catch {
    return fallback;
  }
}
export function writeJSON(key: string, value: unknown): void {
  try {
    window.localStorage.setItem(key, JSON.stringify(value));
  } catch { /* ignore */ }
}

export function useStored<T>(key: string, initial: T): [T, (v: T | ((p: T) => T)) => void] {
  const [value, setValue] = useState<T>(() => readJSON(key, initial));
  const set = useCallback(
    (v: T | ((p: T) => T)) => {
      setValue((prev) => {
        const next = typeof v === 'function' ? (v as (p: T) => T)(prev) : v;
        writeJSON(key, next);
        return next;
      });
    },
    [key],
  );
  return [value, set];
}

/** The two storage calls the recent-lookups list needs. The default wraps the guarded readJSON / writeJSON above. */
export interface KeyValueStore { read<T>(key: string, fallback: T): T; write(key: string, value: unknown): void }
const browserKV: KeyValueStore = { read: readJSON, write: writeJSON };

export interface Recent { label: string; to: string; kind: string; at: number }
export const RECENT_KEY = 'tl-recent-v1';
export const RECENT_ENABLED_KEY = 'spectrix.recent.enabled';
/**
 * The recent-lookups list is off until the analyst switches it on in this browser, like the phishing history and saved
 * graphs: it holds the looked-up indicators unencrypted, and a web page cannot tell whether a computer is shared.
 */
export const RECENT_ENABLED_DEFAULT = false;
export const RECENT_MAX = 12;

export const recentEnabled = (store: KeyValueStore = browserKV): boolean => {
  try { return store.read<boolean>(RECENT_ENABLED_KEY, RECENT_ENABLED_DEFAULT) === true; } catch { return false; }
};

const rawRecent = (store: KeyValueStore): Recent[] => {
  try {
    const v = store.read<unknown>(RECENT_KEY, []);
    return Array.isArray(v) ? (v as Recent[]) : [];
  } catch { return []; }
};
const writeRecent = (store: KeyValueStore, list: Recent[]) => { try { store.write(RECENT_KEY, list); } catch { /* ignore */ } };

/**
 * Remembers a lookup, only while the switch is on. With the switch off nothing is written, and a list left over from
 * before the switch existed (or from before it was turned off) is cleared.
 */
export function pushRecent(item: Omit<Recent, 'at'>, store: KeyValueStore = browserKV, now = Date.now()): void {
  if (!recentEnabled(store)) {
    if (rawRecent(store).length) writeRecent(store, []);
    return;
  }
  const list = rawRecent(store).filter((r) => r.to !== item.to);
  list.unshift({ ...item, at: now });
  writeRecent(store, list.slice(0, RECENT_MAX));
}
/** The remembered lookups; always empty (and cleared from storage) while the switch is off. */
export function readRecent(store: KeyValueStore = browserKV): Recent[] {
  if (!recentEnabled(store)) {
    if (rawRecent(store).length) writeRecent(store, []);
    return [];
  }
  return rawRecent(store).slice(0, RECENT_MAX);
}
export const clearRecent = (store: KeyValueStore = browserKV) => writeRecent(store, []);
/** Turning the switch off also clears the list, so nothing remembered stays behind. */
export function setRecentEnabled(on: boolean, store: KeyValueStore = browserKV): void {
  try { store.write(RECENT_ENABLED_KEY, on); } catch { /* ignore */ }
  if (!on) clearRecent(store);
}
