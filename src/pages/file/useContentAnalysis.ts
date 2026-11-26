/**
 * Owns one file's content analysis: the worker run (progress, cancel, hard timeout), the machine translation of
 * foreign-language wording, and the URL / capture / hash enrichment. Loading another file, or leaving the page, aborts both and drops any late result.
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import type { ContentReport } from '../../../shared/fileContent/types';
import { runContentAnalysis } from '../../lib/contentAnalysis';
import { createContentWorker } from '../../lib/contentWorkerFactory';
import { browserDeps, translateDeps } from '../../lib/fileContentApi';
import { createPipeline, emptyState, type PipelineState } from '../../lib/fileContentPipeline';
import { translateWording } from '../../lib/fileTranslate';
import { applyWordingTranslation, type FileTranslation } from '../../../shared/fileContent/wording';

export type ContentState =
  | { status: 'idle' }
  | { status: 'running'; files: number; entry: string }
  | { status: 'done'; report: ContentReport }
  | { status: 'stopped'; reason: 'timeout' | 'cancelled' }
  | { status: 'failed'; message: string }
  /** The analysis worker could not load, so the file was not read (not a sign about the file). */
  | { status: 'unavailable'; message: string };

/** Machine translation of foreign-language wording: idle when none was needed. */
export type WordingState =
  | { status: 'idle' }
  | { status: 'running'; language: string }
  | { status: 'done'; translation: FileTranslation };

export function useContentAnalysis() {
  const [state, setState] = useState<ContentState>({ status: 'idle' });
  const [wording, setWording] = useState<WordingState>({ status: 'idle' });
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
    setWording({ status: 'idle' });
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
    if (out.status === 'done') {
      setState({ status: 'done', report: out.report });
      pipeline.current?.start(out.report);
      // Foreign-language wording: the extracted text (never the file) is machine-translated, then the wording rules run again.
      if (out.wording) {
        const source = out.wording;
        setWording({ status: 'running', language: source.language.name });
        try {
          const t = await translateWording(source, translateDeps(), c.signal);
          if (token !== run.current) return;
          setWording({ status: 'done', translation: t });
          setState({ status: 'done', report: applyWordingTranslation(out.report, source, t) });
        } catch {
          if (token === run.current) setWording({ status: 'idle' }); // cancelled: the report keeps "could not be analysed"
        }
      }
    }
    else if (out.status === 'failed') setState({ status: 'failed', message: out.message });
    else if (out.status === 'unavailable') setState({ status: 'unavailable', message: out.message });
    else setState({ status: 'stopped', reason: out.status });
  }, [reset]);

  const stop = useCallback(() => ctrl.current?.abort(), []);
  useEffect(() => () => { run.current++; ctrl.current?.abort(); pipeline.current?.abort(); }, []);
  return { state, pipe, wording, start, stop, reset, pipeline: pipeline.current! };
}
