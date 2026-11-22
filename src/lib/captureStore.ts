/**
 * Saved sandbox captures, on this device only, and only when the analyst switches it on.
 *
 * Default: nothing from a capture or a live session is written anywhere. Results live in the page's memory and are gone
 * on reload. Three switches, all off by default and remembered per browser:
 *  - "Save capture details on this device": derived data only (shared/captureRecord.ts), in its own IndexedDB database
 *    (spectrix-captures), separate from saved investigations.
 *  - a screenshot is saved only by an explicit "Save screenshot" click, on top of that switch, after a magic-byte and
 *    size check;
 *  - "Also keep raw page HTML on this device": gzip-compressed, capped compressed AND decompressed (also when read back,
 *    against decompression bombs), shown only as escaped text, never part of an export.
 * The store is not encrypted. Every wrapper at the bottom catches storage errors and reports them as a visible state.
 */
import { browserStore, type HistoryStore } from './phishingHistory';
import { parseCaptureRecord, summarizeRecord, toCaptureRecord, type CaptureRecord, type CaptureSummary } from '../../shared/captureRecord';
import { checkImageBytes, decodeBase64, IMAGE_LIMITS } from '../../shared/imageCheck';
import type { SandboxCaptureResult, SandboxScreenshot } from '../../shared/pageCapture';

export const CAPTURE_LIMITS = { records: 50, recordBytes: 200_000, screenshots: 20, screenshotBytes: IMAGE_LIMITS.maxBytes, rawHtmlCompressed: 400_000, rawHtmlDecompressed: 1_000_000 } as const;

export interface StoredImage { mime: string; bytes: Uint8Array }

export interface CaptureStore {
  list(): Promise<CaptureRecord[]>;
  get(id: string): Promise<CaptureRecord | null>;
  put(rec: CaptureRecord): Promise<void>;
  /** Removes the record and its screenshot and raw HTML. */
  delete(id: string): Promise<void>;
  clear(): Promise<void>;
  putScreenshot(id: string, img: StoredImage): Promise<void>;
  getScreenshot(id: string): Promise<StoredImage | null>;
  /** Removes the screenshot bytes only (the record is updated by the caller). */
  deleteScreenshot(id: string): Promise<void>;
  putRawHtml(id: string, gz: Uint8Array): Promise<void>;
  getRawHtml(id: string): Promise<Uint8Array | null>;
  deleteRawHtml(id: string): Promise<void>;
}

/* ------------------------------------------------------------------ memory (tests) */

export function memoryCaptureStore(): CaptureStore & { writes: number } {
  const recs = new Map<string, CaptureRecord>();
  const shots = new Map<string, StoredImage>();
  const html = new Map<string, Uint8Array>();
  const store = {
    writes: 0,
    async list() { return [...recs.values()].map((r) => structuredClone(r)); },
    async get(id: string) { const r = recs.get(id); return r ? structuredClone(r) : null; },
    async put(rec: CaptureRecord) { store.writes++; recs.set(rec.id, structuredClone(rec)); },
    async delete(id: string) { recs.delete(id); shots.delete(id); html.delete(id); },
    async clear() { recs.clear(); shots.clear(); html.clear(); },
    async putScreenshot(id: string, img: StoredImage) { store.writes++; shots.set(id, { mime: img.mime, bytes: img.bytes.slice() }); },
    async getScreenshot(id: string) { return shots.get(id) ?? null; },
    async deleteScreenshot(id: string) { shots.delete(id); },
    async putRawHtml(id: string, gz: Uint8Array) { store.writes++; html.set(id, gz.slice()); },
    async getRawHtml(id: string) { return html.get(id) ?? null; },
    async deleteRawHtml(id: string) { html.delete(id); },
  };
  return store;
}

/* ------------------------------------------------------------------ IndexedDB */

const DB_NAME = 'spectrix-captures';
const RECORDS = 'captures';
const SHOTS = 'screenshots';
const HTML = 'rawHtml';
const ALL = [RECORDS, SHOTS, HTML];

const req = <T,>(r: IDBRequest<T>): Promise<T> => new Promise((resolve, reject) => {
  r.onsuccess = () => resolve(r.result);
  r.onerror = () => reject(r.error ?? new Error('IndexedDB request failed'));
});

export function indexedDbCaptureStore(): CaptureStore {
  let opening: Promise<IDBDatabase> | null = null;
  const open = (): Promise<IDBDatabase> => {
    opening ??= new Promise<IDBDatabase>((resolve, reject) => {
      const r = indexedDB.open(DB_NAME, 1);
      r.onupgradeneeded = () => {
        const db = r.result;
        for (const name of ALL) if (!db.objectStoreNames.contains(name)) db.createObjectStore(name);
      };
      r.onsuccess = () => { r.result.onversionchange = () => { r.result.close(); opening = null; }; resolve(r.result); };
      r.onerror = () => reject(r.error ?? new Error('IndexedDB is unavailable'));
      r.onblocked = () => reject(new Error('IndexedDB is blocked'));
    });
    opening.catch(() => { opening = null; });
    return opening;
  };
  const run = async <T,>(stores: string[], mode: IDBTransactionMode, work: (tx: IDBTransaction) => Promise<T>): Promise<T> => {
    const db = await open();
    const tx = db.transaction(stores, mode);
    const done = new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('IndexedDB transaction failed'));
      tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted'));
    });
    try {
      const out = await work(tx);
      await done;
      return out;
    } catch (e) {
      done.catch(() => {});
      try { tx.abort(); } catch { /* finished */ }
      throw e;
    }
  };
  return {
    list: () => run([RECORDS], 'readonly', async (tx) => (await req<unknown[]>(tx.objectStore(RECORDS).getAll())) as CaptureRecord[]),
    get: (id) => run([RECORDS], 'readonly', async (tx) => ((await req<unknown>(tx.objectStore(RECORDS).get(id))) as CaptureRecord | undefined) ?? null),
    put: (rec) => run([RECORDS], 'readwrite', async (tx) => { tx.objectStore(RECORDS).put(rec, rec.id); }),
    delete: (id) => run(ALL, 'readwrite', async (tx) => { for (const s of ALL) tx.objectStore(s).delete(id); }),
    clear: () => run(ALL, 'readwrite', async (tx) => { for (const s of ALL) tx.objectStore(s).clear(); }),
    putScreenshot: (id, img) => run([SHOTS], 'readwrite', async (tx) => { tx.objectStore(SHOTS).put({ mime: img.mime, bytes: img.bytes }, id); }),
    getScreenshot: (id) => run([SHOTS], 'readonly', async (tx) => ((await req<unknown>(tx.objectStore(SHOTS).get(id))) as StoredImage | undefined) ?? null),
    deleteScreenshot: (id) => run([SHOTS], 'readwrite', async (tx) => { tx.objectStore(SHOTS).delete(id); }),
    putRawHtml: (id, gz) => run([HTML], 'readwrite', async (tx) => { tx.objectStore(HTML).put(gz, id); }),
    getRawHtml: (id) => run([HTML], 'readonly', async (tx) => ((await req<unknown>(tx.objectStore(HTML).get(id))) as Uint8Array | undefined) ?? null),
    deleteRawHtml: (id) => run([HTML], 'readwrite', async (tx) => { tx.objectStore(HTML).delete(id); }),
  };
}

/** The store the app uses; the database is opened on first use, never on import. */
export const browserCaptureStore: CaptureStore = indexedDbCaptureStore();

/* ------------------------------------------------------------------ switches */

export const CAPTURE_SAVE_ENABLED_KEY = 'spectrix.capture.save.enabled';
export const CAPTURE_RAW_HTML_ENABLED_KEY = 'spectrix.capture.rawhtml.enabled';
/** Both off until the analyst switches them on in this browser: the store is not encrypted. */
export const CAPTURE_SAVE_ENABLED_DEFAULT = false;
export const CAPTURE_RAW_HTML_ENABLED_DEFAULT = false;

const flag = (flags: HistoryStore, key: string, def: boolean): boolean => {
  try { return flags.read<boolean>(key, def) === true; } catch { return false; }
};
export const captureSaveEnabled = (flags: HistoryStore = browserStore): boolean => flag(flags, CAPTURE_SAVE_ENABLED_KEY, CAPTURE_SAVE_ENABLED_DEFAULT);
/** Raw HTML needs both switches on. */
export const rawHtmlEnabled = (flags: HistoryStore = browserStore): boolean => captureSaveEnabled(flags) && flag(flags, CAPTURE_RAW_HTML_ENABLED_KEY, CAPTURE_RAW_HTML_ENABLED_DEFAULT);
export function setCaptureSaveEnabled(on: boolean, flags: HistoryStore = browserStore): void {
  try { flags.write(CAPTURE_SAVE_ENABLED_KEY, on); } catch { /* ignore */ }
  if (!on) try { flags.write(CAPTURE_RAW_HTML_ENABLED_KEY, false); } catch { /* ignore */ }
}
export function setRawHtmlEnabled(on: boolean, flags: HistoryStore = browserStore): void {
  try { flags.write(CAPTURE_RAW_HTML_ENABLED_KEY, on); } catch { /* ignore */ }
}

/* ------------------------------------------------------------------ wrappers */

export type SaveOutcome = { ok: true; id: string } | { ok: false; reason: 'off' | 'nothing' | 'too-large' | 'quota' | 'unavailable' | 'invalid' };

const failure = (e: unknown): { ok: false; reason: 'quota' | 'unavailable' } =>
  ({ ok: false, reason: e instanceof DOMException && e.name === 'QuotaExceededError' ? 'quota' : 'unavailable' });

export const SAVE_MESSAGES: Record<Exclude<SaveOutcome, { ok: true }>['reason'], string> = {
  off: 'Saving capture details is switched off.',
  nothing: 'There is no capture to save.',
  'too-large': 'Not saved: larger than the on-device limit.',
  quota: 'Not saved: this browser’s storage is full. Delete saved captures or investigations and try again.',
  unavailable: 'Not saved: this browser’s storage is unavailable (private window, blocked site data, or another tab is upgrading it).',
  invalid: 'Not saved: the image is not a PNG, JPEG or WebP within the size limit.',
};

/**
 * Saves the derived record of a capture. Writes nothing unless the capture switch is on. Keeps at most
 * CAPTURE_LIMITS.records records, removing the oldest (with their screenshots and raw HTML).
 */
export async function saveCapture(result: SandboxCaptureResult, opts: { store: CaptureStore; flags?: HistoryStore; id: string; now: number }): Promise<SaveOutcome> {
  if (!captureSaveEnabled(opts.flags)) return { ok: false, reason: 'off' };
  const rec = toCaptureRecord(result, opts.id, new Date(opts.now).toISOString());
  if (!rec) return { ok: false, reason: 'nothing' };
  if (JSON.stringify(rec).length > CAPTURE_LIMITS.recordBytes) return { ok: false, reason: 'too-large' };
  try {
    const existing = await opts.store.list();
    const excess = existing.filter((r) => r.id !== rec.id).sort((a, b) => (a.savedAt < b.savedAt ? -1 : 1)).slice(0, Math.max(0, existing.length + 1 - CAPTURE_LIMITS.records));
    for (const old of excess) await opts.store.delete(old.id);
    await opts.store.put(rec);
    return { ok: true, id: rec.id };
  } catch (e) {
    return failure(e);
  }
}

/** Explicit "Save screenshot": capture switch on, the record saved, and the image verified by magic bytes and size. */
export async function saveScreenshot(id: string, shot: SandboxScreenshot, opts: { store: CaptureStore; flags?: HistoryStore }): Promise<SaveOutcome> {
  if (!captureSaveEnabled(opts.flags)) return { ok: false, reason: 'off' };
  const m = /^data:(image\/(?:png|jpeg|webp));base64,([A-Za-z0-9+/=]+)$/.exec(shot.dataUri);
  const bytes = m ? decodeBase64(m[2], CAPTURE_LIMITS.screenshotBytes) : null;
  const check = bytes ? checkImageBytes(bytes, { maxBytes: CAPTURE_LIMITS.screenshotBytes }) : null;
  if (!bytes || !check?.ok || check.mime !== m![1]) return { ok: false, reason: 'invalid' };
  try {
    const rec = await opts.store.get(id);
    if (!rec) return { ok: false, reason: 'nothing' };
    const all = await opts.store.list();
    const withShots = all.filter((r) => r.screenshotId && r.id !== id).sort((a, b) => (a.savedAt < b.savedAt ? -1 : 1));
    // Evicted screenshots are deleted, not just unlinked: bytes first, then the record.
    for (const old of withShots.slice(0, Math.max(0, withShots.length + 1 - CAPTURE_LIMITS.screenshots))) {
      await opts.store.deleteScreenshot(old.screenshotId ?? old.id);
      await opts.store.put({ ...old, screenshotId: null });
    }
    await opts.store.putScreenshot(id, { mime: check.mime, bytes });
    await opts.store.put({ ...rec, screenshotId: id });
    return { ok: true, id };
  } catch (e) {
    return failure(e);
  }
}

/** Reads a saved screenshot back, re-checked, as a data: URI for an <img>. */
export async function loadScreenshot(id: string, store: CaptureStore): Promise<string | null> {
  try {
    const img = await store.getScreenshot(id);
    if (!img || !(img.bytes instanceof Uint8Array)) return null;
    const check = checkImageBytes(img.bytes, { maxBytes: CAPTURE_LIMITS.screenshotBytes });
    if (!check.ok) return null;
    let bin = '';
    for (const b of img.bytes) bin += String.fromCharCode(b);
    return `data:${check.mime};base64,${btoa(bin)}`;
  } catch {
    return null;
  }
}

/** gzip with the platform's CompressionStream. */
export async function gzip(text: string): Promise<Uint8Array> {
  const stream = new Blob([text]).stream().pipeThrough(new CompressionStream('gzip'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/** gunzip that stops (returns null) as soon as the output passes `maxBytes`: a decompression bomb never fills memory. */
export async function gunzipCapped(gz: Uint8Array, maxBytes: number): Promise<string | null> {
  try {
    const reader = new Blob([gz as Uint8Array<ArrayBuffer>]).stream().pipeThrough(new DecompressionStream('gzip')).getReader();
    const parts: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return null;
      }
      parts.push(value);
    }
    const all = new Uint8Array(total);
    let o = 0;
    for (const p of parts) { all.set(p, o); o += p.byteLength; }
    return new TextDecoder().decode(all);
  } catch {
    return null;
  }
}

/** Raw HTML: both switches on, the record saved, size capped before and after compression. */
export async function saveRawHtml(id: string, html: string, opts: { store: CaptureStore; flags?: HistoryStore }): Promise<SaveOutcome> {
  if (!rawHtmlEnabled(opts.flags)) return { ok: false, reason: 'off' };
  if (new TextEncoder().encode(html).length > CAPTURE_LIMITS.rawHtmlDecompressed) return { ok: false, reason: 'too-large' };
  try {
    const rec = await opts.store.get(id);
    if (!rec) return { ok: false, reason: 'nothing' };
    const gz = await gzip(html);
    if (gz.length > CAPTURE_LIMITS.rawHtmlCompressed) return { ok: false, reason: 'too-large' };
    await opts.store.putRawHtml(id, gz);
    await opts.store.put({ ...rec, rawHtmlId: id });
    return { ok: true, id };
  } catch (e) {
    return failure(e);
  }
}

/** Raw HTML read back as text (for an escaped, read-only viewer), or null when missing, too large or damaged. */
export async function loadRawHtml(id: string, store: CaptureStore): Promise<string | null> {
  try {
    const gz = await store.getRawHtml(id);
    if (!(gz instanceof Uint8Array) || gz.length > CAPTURE_LIMITS.rawHtmlCompressed) return null;
    return await gunzipCapped(gz, CAPTURE_LIMITS.rawHtmlDecompressed);
  } catch {
    return null;
  }
}

/** Saved records, re-validated on the way out (a damaged record is dropped), newest first. */
export async function listCaptures(store: CaptureStore): Promise<CaptureSummary[]> {
  try {
    return (await store.list()).map(parseCaptureRecord).filter((r): r is CaptureRecord => !!r).map(summarizeRecord).sort((a, b) => (a.savedAt < b.savedAt ? 1 : -1));
  } catch {
    return [];
  }
}

export async function loadCapture(id: string, store: CaptureStore): Promise<CaptureRecord | null> {
  try {
    return parseCaptureRecord(await store.get(id));
  } catch {
    return null;
  }
}

export async function deleteCapture(id: string, store: CaptureStore): Promise<boolean> {
  try { await store.delete(id); return true; } catch { return false; }
}

export async function clearCaptures(store: CaptureStore): Promise<boolean> {
  try { await store.clear(); return true; } catch { return false; }
}

/** Drops every saved raw HTML (when the raw-HTML switch is turned off and the analyst agrees to delete). */
export async function clearRawHtml(store: CaptureStore): Promise<boolean> {
  try {
    for (const r of await store.list()) {
      if (!r.rawHtmlId) continue;
      await store.deleteRawHtml(r.id);
      await store.put({ ...r, rawHtmlId: null });
    }
    return true;
  } catch {
    return false;
  }
}

/** Drops every saved screenshot (bytes and the record's link), like clearRawHtml. */
export async function clearScreenshots(store: CaptureStore): Promise<boolean> {
  try {
    for (const r of await store.list()) {
      if (!r.screenshotId) continue;
      await store.deleteScreenshot(r.screenshotId);
      await store.put({ ...r, screenshotId: null });
    }
    return true;
  } catch {
    return false;
  }
}
