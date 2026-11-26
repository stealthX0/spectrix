/**
 * Translates the foreign-language wording of a file before the wording rules run, the same way the phishing parse does:
 * Azure Translator on the Worker first (/api/file/translate), and when it cannot (allowance spent, an error, not
 * configured, a language it does not cover) the browser's built-in on-device translator, only when its language pack is
 * already installed (a download needs a click). Only the extracted text is sent, never the file. Never throws for a
 * translation failure: the outcome says why, and the caller keeps the "could not be analysed" finding with that reason.
 * Dependencies are injected so this is unit-tested without a network or a browser.
 */
import { TRANSLATE_MAX_CHARS, type TranslationRequest } from '../../shared/phishing/language';
import type { FileTranslateResponse, FileTranslation, WordingSource } from '../../shared/fileContent/wording';
import type { BrowserTranslateOutcome } from './browserTranslate';

export interface FileTranslateDeps {
  server(text: string, signal?: AbortSignal): Promise<FileTranslateResponse>;
  hasBrowser(): boolean;
  browser(req: TranslationRequest, signal?: AbortSignal): Promise<BrowserTranslateOutcome>;
  browserName(): string;
  /** Longest wait for the browser's translator (default BROWSER_TRANSLATE_TIMEOUT_MS). */
  browserTimeoutMs?: number;
}

/**
 * The browser's built-in translator can stay silent for ever (some builds never answer `availability()`), and the
 * phishing report waits for this step: past this limit the fallback is reported as not answering.
 */
export const BROWSER_TRANSLATE_TIMEOUT_MS = 30_000;

async function withTimeout(p: Promise<BrowserTranslateOutcome>, ms: number, name: string): Promise<BrowserTranslateOutcome> {
  let t: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<BrowserTranslateOutcome>((resolve) => { t = setTimeout(() => resolve({ ok: false, reason: 'failed', detail: `${name}'s built-in translator did not answer within ${Math.round(ms / 1000)} s.` }), ms); });
  try { return await Promise.race([p, late]); } finally { clearTimeout(t); }
}

const isAbort = (e: unknown) => e instanceof Error && e.name === 'AbortError';

export async function translateWording(source: WordingSource, deps: FileTranslateDeps, signal?: AbortSignal): Promise<FileTranslation> {
  const text = source.text.slice(0, TRANSLATE_MAX_CHARS);
  let res: FileTranslateResponse;
  try {
    res = await deps.server(text, signal);
  } catch (e) {
    if (isAbort(e) || signal?.aborted) throw e;
    return { status: 'unavailable', language: source.language, detail: `The translation request failed (${e instanceof Error ? e.message : 'unknown error'}).` };
  }
  const partial = res.partial || source.text.length > TRANSLATE_MAX_CHARS;
  if (res.status === 'translated' || res.status === 'not_needed') return { ...res, partial };
  if (!res.request) return { ...res, partial };
  if (!deps.hasBrowser()) return { ...res, partial, detail: `${res.detail} This browser has no built-in translator to fall back on.` };
  const ctrl = new AbortController();
  const stop = () => ctrl.abort();
  signal?.addEventListener('abort', stop, { once: true });
  let b: BrowserTranslateOutcome;
  try {
    b = await withTimeout(deps.browser(res.request, ctrl.signal), deps.browserTimeoutMs ?? BROWSER_TRANSLATE_TIMEOUT_MS, deps.browserName());
  } finally { signal?.removeEventListener('abort', stop); ctrl.abort(); }
  if (signal?.aborted) throw new DOMException('Aborted', 'AbortError');
  if (!b.ok) return { ...res, partial, detail: `${res.detail} ${b.detail}` };
  const lang = res.language.code ? res.language : { code: b.value.source, name: b.value.source };
  return {
    status: 'translated', engine: 'browser', language: lang, text: b.value.out.join('\n'), partial, attempts: res.attempts,
    detail: `Machine-translated from ${lang.name} to English on this device by ${deps.browserName()}'s built-in translator, because the server translation was unavailable (${res.detail})${partial ? `; only the first ${TRANSLATE_MAX_CHARS.toLocaleString('en')} characters` : ''}.`,
  };
}
