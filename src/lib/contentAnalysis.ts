/**
 * Runs content analysis in a Web Worker with a hard timeout and cancel. If the worker takes longer than the limit
 * (a hostile file, a regex that never ends) it is terminated and the outcome is "stopped: limit reached", never a hang.
 * The worker is injectable so this is unit-tested without a browser.
 */
import { CONTENT_HARD_TIMEOUT_MS } from '../../shared/fileContent/limits';
import type { ContentReport } from '../../shared/fileContent/types';
import type { WordingSource } from '../../shared/fileContent/wording';

export type ContentOutcome =
  | { status: 'done'; report: ContentReport; /** Foreign-language text to translate (see shared/fileContent/wording.ts). */ wording?: WordingSource | null }
  | { status: 'timeout' }
  | { status: 'cancelled' }
  | { status: 'failed'; message: string };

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
    let worker: WorkerLike;
    const done = (r: ContentOutcome) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      o.signal?.removeEventListener('abort', onAbort);
      try { worker?.terminate(); } catch { /* already gone */ }
      resolve(r);
    };
    const onAbort = () => done({ status: 'cancelled' });
    const timer = setTimeout(() => done({ status: 'timeout' }), o.timeoutMs ?? CONTENT_HARD_TIMEOUT_MS);
    o.signal?.addEventListener('abort', onAbort, { once: true });
    try { worker = o.createWorker(); }
    catch (e) { done({ status: 'failed', message: e instanceof Error ? e.message : 'The analysis worker could not start.' }); return; }
    worker.onmessage = (e) => {
      const m = e.data as { type?: string; report?: ContentReport; wording?: WordingSource | null; message?: string; files?: number; entry?: string };
      if (m?.type === 'progress') o.onProgress?.({ files: m.files ?? 0, entry: m.entry ?? '' });
      else if (m?.type === 'done' && m.report) done({ status: 'done', report: m.report, wording: m.wording ?? null });
      else if (m?.type === 'error') done({ status: 'failed', message: m.message ?? 'The analysis failed.' });
    };
    worker.onerror = (e) => done({ status: 'failed', message: e.message ?? 'The analysis worker crashed.' });
    if (source instanceof Uint8Array) {
      const whole = source.byteOffset === 0 && source.byteLength === source.buffer.byteLength && source.buffer instanceof ArrayBuffer;
      worker.postMessage({ type: 'analyze', name, bytes: source }, whole ? [source.buffer as ArrayBuffer] : []);
    } else worker.postMessage({ type: 'analyze', name, file: source });
  });
}
