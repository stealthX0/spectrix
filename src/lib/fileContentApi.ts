/** Browser dependencies for the file-content pipeline: the existing endpoints, nothing new. */
import type { FileReputation, UrlLookup } from '../../shared/types';
import { startCapture } from '../components/sandbox/sandboxApi';
import { api } from './api';
import type { PipelineDeps } from './fileContentPipeline';
import type { FileTranslateResponse } from '../../shared/fileContent/wording';
import { browserLabel, hasBrowserTranslator, translateInBrowser } from './browserTranslate';
import type { FileTranslateDeps } from './fileTranslate';

/** Translation of a file's foreign-language wording: the Worker's Azure Translator, then this browser's own translator. */
export function translateDeps(): FileTranslateDeps {
  return {
    server: (text, signal) => api<FileTranslateResponse>('/api/file/translate', { method: 'POST', body: { text }, signal }).then((r) => r.data),
    hasBrowser: hasBrowserTranslator,
    // the automatic path never starts a language-pack download (that needs a click)
    browser: (req, signal) => translateInBrowser(req, { allowDownload: false, signal }),
    browserName: browserLabel,
  };
}

export function browserDeps(): PipelineDeps {
  return {
    // active: '0' is a passive lookup: only intelligence sources, DNS and RDAP are asked. The file's own links are hostile,
    // so the Worker never requests them; a rendered-page capture (the remote browser) is the one place a page is visited.
    lookup: (url, signal) => api<UrlLookup>('/api/url/lookup', { method: 'POST', body: { q: url, active: '0' }, signal }).then((r) => r.data),
    capture: (url, signal) => startCapture(url, { raw: false }, signal),
    hash: (hash, signal) => api<FileReputation>('/api/file/hash', { params: { hash }, signal }).then((r) => r.data),
    now: () => Date.now(),
    sleep: (ms, signal) => new Promise<void>((resolve, reject) => {
      if (signal.aborted) { reject(new DOMException('Aborted', 'AbortError')); return; }
      const t = setTimeout(resolve, ms);
      signal.addEventListener('abort', () => { clearTimeout(t); reject(new DOMException('Aborted', 'AbortError')); }, { once: true });
    }),
  };
}
