/** Browser bindings for the PBQ lab: storage, entropy, ids, session. The only place that touches window APIs. */
import { withFallback, type KV, type SetResult } from '../../../shared/pbq/storage';
import { SESSION_KEY } from '../../../shared/pbq/storeKeys';

const isQuota = (e: unknown) => e instanceof DOMException && (e.name === 'QuotaExceededError' || e.name === 'NS_ERROR_DOM_QUOTA_REACHED' || e.code === 22);

const local: KV = {
  get: (k) => window.localStorage.getItem(k),
  set: (k, v): SetResult => {
    try { window.localStorage.setItem(k, v); return 'ok'; } catch (e) { return isQuota(e) ? 'quota' : 'error'; }
  },
  remove: (k) => window.localStorage.removeItem(k),
  keys: () => {
    const out: string[] = [];
    for (let i = 0; i < window.localStorage.length; i++) { const k = window.localStorage.key(i); if (k) out.push(k); }
    return out;
  },
};

export const kv = withFallback(local);

/** Entropy for initial seeds (injectable for tests). */
export type Entropy = () => number;
export const cryptoEntropy: Entropy = () => {
  const a = new Uint32Array(1);
  crypto.getRandomValues(a);
  return a[0];
};

export function uid(prefix: string, entropy: Entropy = cryptoEntropy): string {
  return `${prefix}-${entropy().toString(36)}${entropy().toString(36)}`.slice(0, 40);
}

export const now = () => Date.now();

/** A session starts on the first load of the tab (sessionStorage) or with "New session". */
export interface SessionInfo { id: string; covered: string[]; submitted: number }
let memSession: SessionInfo | null = null;
export function getSession(): SessionInfo {
  try {
    const raw = window.sessionStorage.getItem(SESSION_KEY);
    const p = raw ? JSON.parse(raw) as SessionInfo : null;
    if (p && typeof p.id === 'string' && Array.isArray(p.covered) && typeof p.submitted === 'number') return p;
  } catch { /* fall through */ }
  return memSession ?? newSession();
}
function putSession(s: SessionInfo) {
  memSession = s;
  try { window.sessionStorage.setItem(SESSION_KEY, JSON.stringify(s)); } catch { /* memory only */ }
}
export function newSession(): SessionInfo { const s = { id: uid('sess'), covered: [], submitted: 0 }; putSession(s); return s; }
export function noteSubmitted(topics: string[], countsTowardTotal: boolean): SessionInfo {
  const s = getSession();
  const next = { ...s, covered: [...new Set([...s.covered, ...topics])], submitted: s.submitted + (countsTowardTotal ? 1 : 0) };
  putSession(next);
  return next;
}
