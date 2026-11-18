import type { Env } from './env';
import type { ServerTranslator, Translator } from '../../shared/phishing/language';
import type { ProviderStatus } from '../../shared/types';
import { skipped, track } from './providers';
import { takeProviderBudget } from './ratelimit';
import { USER_AGENT } from './safeFetch';

/*
 * Server-side machine translation of non-English e-mail wording: Azure Translator (free F0 tier: 2,000,000 characters a
 * month; Microsoft does not store the text or train on it). When it cannot translate, the parse returns
 * `translationRequest` and the browser's built-in translator is the fallback.
 * Logs carry timing only (engine, language, piece count, characters, milliseconds), never any of the e-mail text or a key.
 */

const PER_CALL_MS = 15_000;

const timingLog = (engine: string, source: string | null, texts: string[], started: number, ok: boolean, extra = '') =>
  console.log(`[translate] ${engine} ${source ?? 'auto'}->en ${ok ? 'ok' : 'failed'} pieces=${texts.length} chars=${texts.reduce((n, t) => n + t.length, 0)} ms=${Date.now() - started}${extra}`);

/* ------------------------------------------------------------------ Azure Translator */

/** Global endpoint, plus the geography endpoints that keep processing inside one area (Europe, North America, Asia Pacific). */
export const AZURE_DEFAULT_ENDPOINT = 'https://api.cognitive.microsofttranslator.com';
const AZURE_HOSTS = new Set(['api.cognitive.microsofttranslator.com', 'api-eur.cognitive.microsofttranslator.com', 'api-nam.cognitive.microsofttranslator.com', 'api-apc.cognitive.microsofttranslator.com']);
/** Azure Translator v3 request limits: 1,000 texts and 50,000 characters per call. */
const AZURE_MAX_ITEMS = 1000;
const AZURE_MAX_CHARS = 50_000;
/**
 * Detected codes Azure takes as `from` unchanged. Anything else (Chinese, whose script franc cannot tell; Serbian, written in
 * two scripts; languages Azure may not cover) is sent without `from`, and Azure detects the language itself.
 */
const AZURE_FROM = new Set('es pt fr de it nl pl ro cs hu sv tr id ms vi sw ha yo ig zu so mg hr bs az uz ru uk bg kk ar ur fa ps hi mr ne bn gu pa ta kn ml or ja ko th my km lo el he ka hy am'.split(' '));
const azureFrom = (code: string | null) => (code === 'tl' ? 'fil' : code && AZURE_FROM.has(code) ? code : null);

/** The configured endpoint when it is one of Azure Translator's own hosts over https, else null. */
export function azureEndpoint(env: Env): string | null {
  const raw = env.AZURE_TRANSLATOR_ENDPOINT?.trim() || AZURE_DEFAULT_ENDPOINT;
  try {
    const u = new URL(raw);
    return u.protocol === 'https:' && AZURE_HOSTS.has(u.hostname) && (u.pathname === '/' || u.pathname === '') ? u.origin : null;
  } catch { return null; }
}

/** Splits texts into Azure-sized batches (at most 1,000 texts and 50,000 characters each). */
function batches(texts: string[]): string[][] {
  const out: string[][] = [];
  let cur: string[] = [], size = 0;
  for (const t of texts) {
    if (cur.length && (cur.length >= AZURE_MAX_ITEMS || size + t.length > AZURE_MAX_CHARS)) { out.push(cur); cur = []; size = 0; }
    cur.push(t); size += t.length;
  }
  if (cur.length) out.push(cur);
  return out;
}

class AzureError extends Error {}

/** One Azure Translator call. Errors carry the HTTP status and Azure's numeric error code only, never the key or text. */
async function azureCall(endpoint: string, env: Env, texts: string[], from: string | null): Promise<{ out: string[]; detected: string[] }> {
  const q = new URLSearchParams({ 'api-version': '3.0', to: 'en' });
  if (from) q.set('from', from);
  const headers: Record<string, string> = { 'content-type': 'application/json', accept: 'application/json', 'user-agent': USER_AGENT, 'ocp-apim-subscription-key': env.AZURE_TRANSLATOR_KEY! };
  if (env.AZURE_TRANSLATOR_REGION?.trim()) headers['ocp-apim-subscription-region'] = env.AZURE_TRANSLATOR_REGION.trim();
  let res: Response;
  try {
    res = await fetch(`${endpoint}/translate?${q}`, { method: 'POST', headers, body: JSON.stringify(texts.map((Text) => ({ Text }))), signal: AbortSignal.timeout(PER_CALL_MS) });
  } catch (e) {
    throw new AzureError(e instanceof Error && (e.name === 'TimeoutError' || e.name === 'AbortError') ? 'timed out' : 'unreachable');
  }
  if (!res.ok) {
    let code = '';
    try { const c = ((await res.json()) as { error?: { code?: unknown } })?.error?.code; if (typeof c === 'number' || (typeof c === 'string' && /^\d{1,7}$/.test(c))) code = `, code ${c}`; } catch { /* no body */ }
    const why = res.status === 401 ? 'rejected the key'
      : res.status === 403 ? 'refused the request (the free monthly allowance may be used up, or the key and region do not match)'
      : res.status === 429 ? 'rate limit reached'
      : res.status === 400 ? 'rejected the request'
      : 'returned an error';
    throw new AzureError(`${why} (HTTP ${res.status}${code})`);
  }
  let body: unknown;
  try { body = await res.json(); } catch { throw new AzureError('returned a malformed response'); }
  if (!Array.isArray(body) || body.length !== texts.length) throw new AzureError('returned a malformed response');
  const out: string[] = [], detected: string[] = [];
  for (const row of body as { translations?: { text?: unknown }[]; detectedLanguage?: { language?: unknown } }[]) {
    const t = row?.translations?.[0]?.text;
    out.push(typeof t === 'string' ? t : '');
    const d = row?.detectedLanguage?.language;
    detected.push(typeof d === 'string' ? d : '');
  }
  return { out, detected };
}

/** The language Azure detected for most of the characters. */
function mainLanguage(texts: string[], detected: string[]): string | undefined {
  const weight = new Map<string, number>();
  detected.forEach((d, i) => { if (d) weight.set(d, (weight.get(d) ?? 0) + texts[i].length); });
  return [...weight].sort((a, b) => b[1] - a[1])[0]?.[0];
}

/**
 * Azure Translator, the server translator. No cap of the tool's own: Azure's free 2,000,000 characters a month is the limit
 * (once spent Azure refuses with HTTP 403, never bills, and the browser's translator is offered instead). It still draws on
 * the `azuretranslator` character budget, which is unlimited unless AZURETRANSLATOR_DAILY is set. A refused budget, a
 * rejected key or a timeout returns `{ error }`. Unconfigured (no key, or an endpoint that is not Azure's) is reported, not hidden.
 */
export function azureTranslator(env: Env): ServerTranslator {
  const base = { engine: 'azure' as const, name: 'Azure Translator', detects: true };
  if (!env.AZURE_TRANSLATOR_KEY?.trim()) return { ...base, off: 'not configured (no AZURE_TRANSLATOR_KEY)' };
  const endpoint = azureEndpoint(env);
  if (!endpoint) return { ...base, off: 'not configured (AZURE_TRANSLATOR_ENDPOINT must be an Azure Translator global or geography endpoint)' };
  const translate: Translator = async (texts, source) => {
    const providers: ProviderStatus[] = [];
    const chars = texts.reduce((n, t) => n + t.length, 0);
    const budget = await takeProviderBudget(env, 'azuretranslator', Date.now(), chars);
    if (!budget.ok) {
      skipped(providers, base.name, budget.why ?? 'budget reached');
      return { error: providers[0].error! };
    }
    const started = Date.now();
    const from = azureFrom(source);
    const r = await track(providers, base.name, async () => {
      const out: string[] = [], detected: string[] = [];
      for (const b of batches(texts)) {
        const part = await azureCall(endpoint, env, b, from);
        out.push(...part.out); detected.push(...part.detected);
      }
      return { out, detected };
    });
    timingLog('azure', from, texts, started, !!r, r ? '' : ` error=${JSON.stringify(providers[0]?.error ?? '').slice(0, 200)}`);
    if (!r) return { error: providers[0]?.error ?? 'translation failed' };
    return { out: r.out, ...(from ? {} : { detected: mainLanguage(texts, r.detected) }) };
  };
  return { ...base, translate };
}

/**
 * The server translators in order (only Azure Translator; Cloudflare Workers AI was removed because its no-retention
 * commitment could not be confirmed in Cloudflare's data processing addendum). Empty when TRANSLATE_CONTENT is "false".
 */
export function serverTranslators(env: Env): ServerTranslator[] {
  if (env.TRANSLATE_CONTENT === 'false') return [];
  return [azureTranslator(env)];
}
