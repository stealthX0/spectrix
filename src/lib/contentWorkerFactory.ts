/** Browser-only: the real analysis worker (kept apart so tests can import the runner without a bundler). */
import type { WorkerLike } from './contentAnalysis';

export const createContentWorker = (): WorkerLike =>
  new Worker(new URL('./contentWorker.ts', import.meta.url), { type: 'module' }) as unknown as WorkerLike;
