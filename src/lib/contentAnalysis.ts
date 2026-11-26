/**
 * Runs content analysis in a Web Worker with a hard timeout and cancel. If the worker takes longer than the limit
 * (a hostile file, a regex that never ends) it is terminated and the outcome is "stopped: limit reached", never a hang.
 * The worker is injectable so this is unit-tested without a browser.
 *
 * The worker posts `ready` once its script has loaded, and only then is the file sent. An error before `ready` means
 * the script never loaded (a network error, a blocked request): nothing about the file is involved, so the worker is
 * started once more, and if it still cannot load the outcome is `unavailable`, never a "failed" that blames the file.
 * Waiting for `ready` also keeps the bytes, which are transferred, out of a worker that never ran.
 */
import { CONTENT_HARD_TIMEOUT_MS } from '../../shared/fileContent/limits';
import type { ContentReport } from '../../shared/fileContent/types';
import type { WordingSource } from '../../shared/fileContent/wording';

export type ContentOutcome =
  | { status: 'done'; report: ContentReport; /** Foreign-language text to translate (see shared/fileContent/wording.ts). */ wording?: WordingSource | null }
  | { status: 'timeout' }
  | { status: 'cancelled' }
  | { status: 'failed'; message: string }
  /** The worker never loaded, so the file was not read: a gap in coverage, not a sign about the file. */
  | { status: 'unavailable'; message: string };

/** How often a worker that did not load is started again before the outcome is `unavailable`. */
export const WORKER_LOAD_RETRIES = 1;
export const WORKER_UNAVAILABLE = 'The analysis worker could not be loaded in this browser, so the inside of the file was not read. Reload the page and try again; if it keeps happening, check that an extension or network filter is not blocking the app\'s scripts.';

export interface WorkerLike {
  postMessage(m: unknown, transfer?: Transferable[]): void;
  terminate(): void;
  onmessage: ((e: { data: unknown }) => void) | null;
  onerror: ((e: { message?: string }) => void) | null;
}

export interface RunOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
  onProgress?: (p: { files: number; entry: string }) => void;
  createWorker: () => WorkerLike;
}

/**
 * `source` is the File, or bytes the page already read: those are transferred to the worker, not copied, so a large
 * file is held once (the caller's buffer is detached and must not be used afterwards).
 */
export function runContentAnalysis(source: Blob | Uint8Array, name: string, o: RunOptions): Promise<ContentOutcome> {
  return new Promise((resolve) => {
    if (o.signal?.aborted) { resolve({ status: 'cancelled' }); return; }
    let finished = false;
    let worker: WorkerLike | undefined;
    const kill = () => { try { worker?.terminate(); } catch { /* already gone */ } worker = undefined; };
    const done = (r: ContentOutcome) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      o.signal?.removeEventListener('abort', onAbort);
      kill();
      resolve(r);
    };
    const onAbort = () => done({ status: 'cancelled' });
    const timer = setTimeout(() => done({ status: 'timeout' }), o.timeoutMs ?? CONTENT_HARD_TIMEOUT_MS);
    o.signal?.addEventListener('abort', onAbort, { once: true });

    const send = (w: WorkerLike) => {
      if (source instanceof Uint8Array) {
        const whole = source.byteOffset === 0 && source.byteLength === source.buffer.byteLength && source.buffer instanceof ArrayBuffer;
        w.postMessage({ type: 'analyze', name, bytes: source }, whole ? [source.buffer as ArrayBuffer] : []);
      } else w.postMessage({ type: 'analyze', name, file: source });
    };

    const start = (retriesLeft: number) => {
      let w: WorkerLike;
      try { w = o.createWorker(); }
      catch (e) { done({ status: 'unavailable', message: e instanceof Error && e.message ? `${WORKER_UNAVAILABLE} (${e.message.slice(0, 120)})` : WORKER_UNAVAILABLE }); return; }
      worker = w;
      let ready = false;
      w.onmessage = (e) => {
        if (finished || worker !== w) return;
        const m = e.data as { type?: string; report?: ContentReport; wording?: WordingSource | null; message?: string; files?: number; entry?: string };
        if (m?.type === 'ready') { if (!ready) { ready = true; send(w); } }
        else if (m?.type === 'progress') o.onProgress?.({ files: m.files ?? 0, entry: m.entry ?? '' });
        else if (m?.type === 'done' && m.report) done({ status: 'done', report: m.report, wording: m.wording ?? null });
        else if (m?.type === 'error') done({ status: 'failed', message: m.message ?? 'The analysis failed.' });
      };
      w.onerror = (e) => {
        if (finished || worker !== w) return;
        if (ready) { done({ status: 'failed', message: e.message || 'The analysis worker crashed.' }); return; }
        // the script never loaded: the file was not sent, so starting again is safe
        kill();
        if (retriesLeft > 0) start(retriesLeft - 1);
        else done({ status: 'unavailable', message: WORKER_UNAVAILABLE });
      };
    };
    start(WORKER_LOAD_RETRIES);
  });
}
