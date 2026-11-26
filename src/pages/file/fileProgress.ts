/**
 * The File page's stages while a dropped file is analysed, and whether all of them have ended. Pure (no React), so the
 * gating is unit-tested: the report must not appear before the rendered-page captures and content analysis are done.
 */
import type { Stage } from '../../components/StageProgress';
import type { PipelineState } from '../../lib/fileContentPipeline';
import type { ContentState, WordingState } from './useContentAnalysis';

export interface FileProgress {
  content: ContentState;
  wording: WordingState;
  pipe: PipelineState;
  /** The file's own hash reputation request. */
  rep: 'idle' | 'loading' | 'success' | 'error';
}

const contentEnded = (c: ContentState) => c.status !== 'idle' && c.status !== 'running';

/** True when nothing is left running: the report can be shown. */
export function fileReportReady(p: FileProgress): boolean {
  return contentEnded(p.content) && p.wording.status !== 'running' && !p.pipe.busy && (p.rep === 'success' || p.rep === 'error');
}

export function fileStages(p: FileProgress): Stage[] {
  const c = p.content;
  const steps = (kind: 'lookup' | 'capture') => p.pipe.urls.map((u) => u[kind]).filter((s) => s.status !== 'idle');
  const left = (list: { status: string }[]) => list.filter((s) => s.status === 'queued' || s.status === 'running').length;
  const lookups = steps('lookup');
  const captures = steps('capture');
  const hashes = p.pipe.hashes.map((h) => h.lookup).filter((s) => s.status !== 'idle');
  const enrich = (list: { status: string }[], what: string): Pick<Stage, 'state' | 'note'> => {
    if (!contentEnded(c)) return { state: 'waiting', note: 'starts when the content analysis has read the file' };
    if (!list.length) return { state: 'none', note: `no ${what}` };
    const n = left(list);
    return n ? { state: 'running', note: `${list.length - n} of ${list.length} finished` } : { state: 'done', note: `${list.length} finished` };
  };
  return [
    { id: 'static', label: 'Static check in your browser', state: 'done', note: 'hashes, type, entropy, structure' },
    {
      id: 'content', label: 'Content analysis (inside the file)',
      state: contentEnded(c) ? (p.wording.status === 'running' ? 'running' : 'done') : 'running',
      note: c.status === 'running' ? `${c.files} part${c.files === 1 ? '' : 's'} read${c.entry ? `, now ${c.entry}` : ''}`
        : p.wording.status === 'running' ? `translating the ${p.wording.language} wording so the rules can read it`
        : c.status === 'done' ? `${c.report.urls.length} link${c.report.urls.length === 1 ? '' : 's'} and ${c.report.embedded.length} embedded file${c.report.embedded.length === 1 ? '' : 's'} found`
        : c.status === 'stopped' ? (c.reason === 'timeout' ? 'stopped at the time limit' : 'cancelled')
        : c.status === 'failed' ? 'failed' : c.status === 'unavailable' ? 'could not start' : undefined,
    },
    { id: 'lookups', label: 'Link lookups', ...enrich(lookups, 'links to look up') },
    { id: 'captures', label: 'Rendered pages (remote browser)', ...enrich(captures, 'pages to render') },
    { id: 'hashes', label: 'Embedded file hashes', ...enrich(hashes, 'embedded files') },
    { id: 'rep', label: 'File hash reputation', state: p.rep === 'success' || p.rep === 'error' ? 'done' : 'running', note: 'VirusTotal, MalwareBazaar, CIRCL, Hybrid Analysis' },
  ];
}
