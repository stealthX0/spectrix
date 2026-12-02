/**
 * Versioned, failure-tolerant storage over an injected key/value store (localStorage in the browser, a fake in tests).
 * Every value is wrapped as { v, data }; reads validate and migrate; writes report quota errors instead of throwing.
 */
import { PBQ_KEY_PREFIX } from './storeKeys';

export type SetResult = 'ok' | 'quota' | 'error';
export interface KV {
  get(key: string): string | null;
  set(key: string, value: string): SetResult;
  remove(key: string): void;
  keys(): string[];
}

export function memoryKV(init: Record<string, string> = {}, quotaBytes = Infinity): KV & { data: Record<string, string> } {
  const data: Record<string, string> = { ...init };
  const size = () => Object.entries(data).reduce((s, [k, v]) => s + k.length + v.length, 0);
  return {
    data,
    get: (k) => (Object.prototype.hasOwnProperty.call(data, k) ? data[k] : null),
    set: (k, v) => {
      const prev = data[k];
      data[k] = v;
      if (size() > quotaBytes) { if (prev === undefined) delete data[k]; else data[k] = prev; return 'quota'; }
      return 'ok';
    },
    remove: (k) => { delete data[k]; },
    keys: () => Object.keys(data),
  };
}

/** Wraps a KV so failed reads fall back to the in-memory copy written this session. */
export function withFallback(primary: KV): KV & { degraded: () => boolean } {
  const mem = memoryKV();
  let failed = false;
  return {
    degraded: () => failed,
    get: (k) => mem.get(k) ?? safe(() => primary.get(k), null),
    set: (k, v) => {
      const r = safe<SetResult>(() => primary.set(k, v), 'error');
      if (r === 'ok') { mem.remove(k); return 'ok'; }
      if (r === 'error') { failed = true; mem.set(k, v); return 'ok'; }
      return r;
    },
    remove: (k) => { mem.remove(k); safe(() => primary.remove(k), undefined); },
    keys: () => [...new Set([...mem.keys(), ...safe(() => primary.keys(), [] as string[])])],
  };
}

function safe<T>(f: () => T, fallback: T): T { try { return f(); } catch { return fallback; } }

export interface Slot<T> { key: string; version: number; empty: () => T; validate: (x: unknown) => T | null; migrate?: (v: number, data: unknown) => unknown }

export function readSlot<T>(kv: KV, slot: Slot<T>): T {
  const raw = safe(() => kv.get(slot.key), null);
  if (raw === null) return slot.empty();
  try {
    const parsed = JSON.parse(raw) as { v?: unknown; data?: unknown };
    if (!parsed || typeof parsed !== 'object') return slot.empty();
    let data = parsed.data;
    if (parsed.v !== slot.version) {
      if (!slot.migrate || typeof parsed.v !== 'number') return slot.empty();
      data = slot.migrate(parsed.v, data);
    }
    return slot.validate(data) ?? slot.empty();
  } catch {
    return slot.empty();
  }
}

export function writeSlot<T>(kv: KV, slot: Slot<T>, data: T): SetResult {
  return kv.set(slot.key, JSON.stringify({ v: slot.version, data }));
}

/** Read-modify-write at save time (another tab may have written since we last read). */
export function updateSlot<T>(kv: KV, slot: Slot<T>, f: (cur: T) => T): { value: T; result: SetResult } {
  const value = f(readSlot(kv, slot));
  return { value, result: writeSlot(kv, slot, value) };
}

export function clearAll(kv: KV): number {
  const keys = kv.keys().filter((k) => k.startsWith(PBQ_KEY_PREFIX));
  for (const k of keys) kv.remove(k);
  return keys.length;
}

export const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === 'object' && !Array.isArray(x);
