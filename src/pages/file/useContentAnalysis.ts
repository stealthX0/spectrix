/**
 * Owns one file's content analysis: the worker run (progress, cancel, hard timeout) and the URL / capture / hash
 * enrichment. Loading another file, or leaving the page, aborts both and drops any late result.
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import type { ContentReport } from '../../../shared/fileContent/types';
import { runContentAnalysis } from '../../lib/contentAnalysis';
import { createContentWorker } from '../../lib/contentWorkerFactory';
import { browserDeps } from '../../lib/fileContentApi';
import { createPipeline, emptyState, type PipelineState } from '../../lib/fileContentPipeline';

export type ContentState =
  | { status: 'idle' }
  | { status: 'running'; files: number; entry: string }
  | { status: 'done'; report: ContentReport }
  | { status: 'stopped'; reason: 'timeout' | 'cancelled' }
  | { status: 'failed'; message: string };

export function useContentAnalysis() {
  const [state, setState] = useState<ContentState>({ status: 'idle' });
  const [pipe, setPipe] = useState<PipelineState>(emptyState());
  const run = useRef(0);
  const ctrl = useRef<AbortController | null>(null);
  const pipeline = useRef<ReturnType<typeof createPipeline> | null>(null);
  pipeline.current ??= createPipeline(browserDeps(), setPipe);

  const reset = useCallback(() => {
    run.current++;
    ctrl.current?.abort();
    ctrl.current = null;
    pipeline.current?.abort();
    setState({ status: 'idle' });
  }, []);

  /** `bytes`, when the page already read the file, are handed to the worker (transferred, not copied). */
  const start = useCallback(async (file: File, bytes?: Uint8Array) => {
    reset();
    const token = ++run.current;
    const c = new AbortController();
    ctrl.current = c;
    setState({ status: 'running', files: 0, entry: '' });
    const out = await runContentAnalysis(bytes ?? file, file.name, {
      signal: c.signal,
      createWorker: createContentWorker,
      onProgress: (p) => { if (token === run.current) setState({ status: 'running', files: p.files, entry: p.entry }); },
    });
    if (token !== run.current) return; // another file was loaded meanwhile: this result belongs to nobody now
    if (out.status === 'done') { setState({ status: 'done', report: out.report }); pipeline.current?.start(out.report); }
    else if (out.status === 'failed') setState({ status: 'failed', message: out.message });
    else setState({ status: 'stopped', reason: out.status });
  }, [reset]);

  const stop = useCallback(() => ctrl.current?.abort(), []);
  useEffect(() => () => { run.current++; ctrl.current?.abort(); pipeline.current?.abort(); }, []);
  return { state, pipe, start, stop, reset, pipeline: pipeline.current! };
}
