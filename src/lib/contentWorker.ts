/// <reference lib="webworker" />
/**
 * Web Worker entry: runs the content analysis off the main thread so a hostile file cannot freeze the page. The file
 * arrives as bytes the page already read (transferred, not copied) or as a File read here. Nothing is sent from here;
 * foreign-language wording is handed back to the page, which sends that text (never the file) for translation.
 */
import { analyzeContentWithWording } from '../../shared/fileContent/analyze';
import type { ContentReport } from '../../shared/fileContent/types';
import type { WordingSource } from '../../shared/fileContent/wording';

export type ToWorker = { type: 'analyze'; name: string; file?: Blob; bytes?: Uint8Array };
export type FromWorker =
  | { type: 'ready' }
  | { type: 'progress'; files: number; entry: string }
  | { type: 'done'; report: ContentReport; wording: WordingSource | null }
  | { type: 'error'; message: string };

const post = (m: FromWorker) => (self as unknown as { postMessage(m: FromWorker): void }).postMessage(m);

self.onmessage = async (e: MessageEvent<ToWorker>) => {
  const m = e.data;
  if (m?.type !== 'analyze') return;
  try {
    const bytes = m.bytes ?? new Uint8Array(await m.file!.arrayBuffer());
    let last = 0;
    const { report, wording } = await analyzeContentWithWording(bytes, m.name, {
      now: () => performance.now(),
      onProgress: (p) => { if (p.files - last >= 25 || p.files <= 3) { last = p.files; post({ type: 'progress', files: p.files, entry: p.entry }); } },
    });
    post({ type: 'done', report, wording });
  } catch (err) {
    post({ type: 'error', message: err instanceof Error ? err.message.slice(0, 200) : 'The analysis failed.' });
  }
};

// The script has loaded: the page sends the file only after this (see src/lib/contentAnalysis.ts).
post({ type: 'ready' });
