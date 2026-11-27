/**
 * The capture steps shared by every sandbox mutation (automatic capture, URL Sandbox session, final re-analysis) and the
 * analysis of what they returned. One place, so the three paths extract, check and analyse a page identically.
 */
import { skipped } from './providers';
import { STEP } from './sandbox';
import { checkScreenshot } from '../../shared/imageCheck';
import { reduceLiveCapture, sanitizeCapture, type CaptureBqlData, type PageCapture, type PageTranslation, type SandboxScreenshot } from '../../shared/pageCapture';
import { analyzePage } from '../../shared/pageAnalysis';
import { translatePage } from '../../shared/pageTranslation';
import type { ServerTranslator } from '../../shared/phishing/language';
import type { ProviderStatus, UrlSignal } from '../../shared/types';

/**
 * BrowserQL fields of a page capture. Step timeouts bound the browser time (and so the units). A failed step does not
 * stop the later ones (BrowserQL runs every top-level field and reports per-step errors), so a page that never finishes
 * loading is still extracted and screenshotted. Expects the variables `$url` (with `navigate`) and `$script`.
 */
export function captureFields(opts: { navigate: boolean; rawHtml?: boolean; extractMs?: number; screenshotMs?: number }): string {
  return [
    opts.navigate ? '  goto(url: $url, waitUntil: load, timeout: 15000) { status url }' : '',
    opts.navigate ? '  idle: waitForNetworkIdle(idleTime: 500, timeout: 4000) { time }' : '',
    '  responses: response(wait: false) { url status type method headers { name value } }',
    `  extract: evaluate(content: $script, timeout: ${opts.extractMs ?? 8000}) { value }`,
    `  screenshot(type: jpeg, quality: 55, timeout: ${opts.screenshotMs ?? 6000}) { base64 format }`,
    opts.rawHtml ? '  rawhtml: html(timeout: 4000) { html }' : '',
  ].filter(Boolean).join('\n');
}

export interface CaptureData extends CaptureBqlData {
  screenshot?: { base64?: unknown } | null;
  reconnect?: { browserQLEndpoint?: unknown; browserWSEndpoint?: unknown } | null;
}

export interface AnalysedCapture { capture: PageCapture; signals: UrlSignal[]; screenshot: SandboxScreenshot | null; rawHtml: string | null; translation: PageTranslation | null }

/**
 * Sanitises and analyses one capture, pushing each step (extraction, network log, screenshot, TLS, downloads, raw HTML)
 * onto `providers`. `live: true` is the page as it is after the analyst used the live view: every URL is reduced to
 * scheme + host + path and the visible text is dropped after the rules ran, because they can carry what was typed.
 * `translators` (first load only, never `live`): a page that is not in English is machine-translated for the wording rules
 * (shared/pageTranslation.ts); the outcome is a visible step, and a page that could not be translated gets an info note.
 */
export async function analyseCapture(requestedUrl: string, data: CaptureData, stepErrors: { message: string; path: string | null }[], providers: ProviderStatus[], opts: { wantRaw?: boolean; serverFinalUrl?: string | null; live?: boolean; translators?: ServerTranslator[] } = {}): Promise<AnalysedCapture> {
  const errorOf = (path: string) => stepErrors.find((e) => e.path === path)?.message;
  const { capture: sanitized, scripts, rawHtml } = await sanitizeCapture(requestedUrl, data, { keepRawHtml: !!opts.wantRaw && !opts.live });
  providers.push({ name: STEP.extract, ok: !!data.extract?.value, ms: 0, ...(errorOf('extract') ? { error: errorOf('extract') } : !data.extract?.value ? { error: 'The page did not return its structure.' } : {}) });
  providers.push({ name: STEP.network, ok: Array.isArray(data.responses), ms: 0, ...(Array.isArray(data.responses) ? {} : { error: errorOf('responses') ?? 'The network log was not available; hosts come from the page’s resource timing only.' }) });

  // Machine translation of a non-English page for the wording rules. Never in the live re-analysis: after the analyst
  // used the live view, the page text can echo what they typed, and that is never sent anywhere.
  let translation: PageTranslation | null = null;
  if (!opts.live && opts.translators && sanitized.text.trim()) {
    const t0 = Date.now();
    try {
      translation = await translatePage(sanitized, opts.translators);
    } catch {
      translation = { status: 'unavailable', language: { code: null, name: 'an unknown language' }, partial: false, detail: 'The translation step failed.', text: null };
    }
    const ms = Date.now() - t0;
    if (translation.status === 'translated') providers.push({ name: STEP.translation, ok: true, ms });
    else if (translation.status !== 'not_needed') {
      const off = !opts.translators.length || opts.translators.every((t) => !t.translate);
      providers.push({ name: STEP.translation, ok: false, ms, error: `${translation.detail} Wording in ${translation.language.name} was not analysed.`, ...(off ? { skipped: true } : {}) });
    }
  }

  // Script sources are analysed here and dropped: only the findings and the derived identity indicators leave the Worker.
  const analysed = analyzePage(sanitized, scripts, { serverFinalUrl: opts.serverFinalUrl ?? null, translation });
  scripts.length = 0;
  const capture = opts.live ? reduceLiveCapture(analysed.capture) : analysed.capture;
  const signals = opts.live ? analysed.signals.map((s) => ({
    ...s, evidence: s.evidence?.map(stripQueries),
    ...(s.combination ? { combination: { ...s.combination, signals: s.combination.signals.map((x) => ({ ...x, evidence: x.evidence === null ? null : stripQueries(x.evidence) })) } } : {}),
  })) : analysed.signals;

  const shot = checkScreenshot(data.screenshot?.base64);
  providers.push({ name: STEP.screenshot, ok: shot.ok, ms: 0, ...(shot.ok ? {} : { error: errorOf('screenshot') ?? `Screenshot refused: ${shot.reason}` }) });
  if (!opts.live) skipped(providers, STEP.tls, 'BrowserQL does not expose the page’s certificate; use Domain → SSL for certificate details.');
  if (capture.downloads.length) skipped(providers, STEP.downloads, 'Downloads are recorded by name, type and size only: the file is never fetched, opened or hashed.');
  if (opts.wantRaw && !opts.live) providers.push({ name: STEP.rawHtml, ok: rawHtml !== null, ms: 0, ...(rawHtml !== null ? {} : { error: errorOf('rawhtml') ?? 'Not returned.' }) });

  return {
    capture,
    signals,
    translation,
    rawHtml: opts.live ? null : rawHtml,
    screenshot: shot.ok ? { dataUri: shot.dataUri, mime: shot.mime, width: shot.width, height: shot.height, bytes: shot.bytes, takenAt: new Date().toISOString(), pageUrl: capture.finalUrl } : null,
  };
}

/** Drops the query string and fragment of every URL in a piece of evidence text. */
export const stripQueries = (text: string): string => text.replace(/(https?:\/\/[^\s?#"'<>]+)[?#][^\s"'<>]*/gi, '$1');
