/**
 * Rendered-page capture: the data model and the sanitiser that turns what Browserless returned into it (pure).
 *
 * Everything that comes back from the remote browser was produced by the page under investigation, so it is hostile
 * input: the in-page extraction script runs inside that page and a page can tamper with any API it uses. The sanitiser
 * therefore re-validates every value: URLs must parse as http(s), hosts are canonicalised, strings and lists are capped,
 * hashes must be 64 hex characters. Whatever had to be cut is listed in `truncated` so it is shown, never silently lost.
 *
 * Nothing here renders, executes or fetches anything. Script sources are returned separately (`scriptSources`) for the
 * analysis rules, in memory only: they are never part of the capture that leaves the Worker.
 */
import { normalizeHostname } from './domain';
import { auditSecurityHeaders, parseSetCookie } from './security';
import { registrableOf } from './phishing/domains';
import type { ProviderStatus, UrlSignal, UrlTraceHop } from './types';

export const CAPTURE_LIMITS = {
  hosts: 150,
  requests: 300,
  documents: 20,
  headers: 60,
  meta: 40,
  forms: 20,
  inputsPerForm: 40,
  orphanInputs: 40,
  scripts: 50,
  scriptBytes: 262_144,
  scriptBytesTotal: 786_432,
  iframes: 30,
  linkHosts: 200,
  textChars: 20_000,
  title: 300,
  downloads: 20,
  /** Raw HTML handed back only when the analyst asked to keep it (raw-HTML toggle). */
  rawHtmlBytes: 1_000_000,
} as const;

export interface CaptureInput { tag: string; type: string; name: string | null; autocomplete: string | null }

export interface CaptureForm {
  /** Absolute action URL; the page URL when the form has no action attribute. */
  actionUrl: string | null;
  actionHost: string | null;
  actionPath: string | null;
  method: 'get' | 'post' | 'dialog' | 'other';
  /** The action posts to another registrable domain than the page. */
  crossSite: boolean;
  /** `javascript:` / `data:` / `blob:` or an unparseable action. */
  scriptedAction: boolean;
  inputs: CaptureInput[];
  hiddenNames: string[];
  hasPassword: boolean;
  hasCard: boolean;
  hasOtp: boolean;
  hasEmail: boolean;
  /** false for the pseudo-form that collects inputs outside any <form>. */
  real: boolean;
}

export interface CaptureScript { src: string | null; host: string | null; inline: boolean; bytes: number; sha256: string | null; flags: string[]; available: boolean }
export interface CaptureIframe { src: string | null; host: string | null; hidden: boolean; width: number | null; height: number | null; sandboxed: boolean }
export interface CaptureRequest { url: string; host: string; type: string; method: string; status: number | null }
export interface CaptureDownload { url: string; host: string; fileName: string | null; contentType: string | null; bytes: number | null }
export interface CaptureHop { url: string; status: number | null }

export interface PageCapture {
  requestedUrl: string;
  finalUrl: string | null;
  finalHost: string | null;
  status: number | null;
  /** Server-side redirect chain seen by the browser (document responses in order). */
  documents: CaptureHop[];
  title: string;
  lang: string | null;
  meta: { name: string; content: string }[];
  metaRefresh: { seconds: number; url: string | null } | null;
  canonical: string | null;
  headers: { name: string; value: string }[];
  securityHeaders: { grade: string; score: number; missing: string[] } | null;
  cookies: { name: string; secure: boolean; httpOnly: boolean; sameSite: string | null }[];
  /** SHA-256 of the serialised rendered DOM and its size (from the raw HTML when it was fetched, else computed in the page). */
  domSha256: string | null;
  domBytes: number;
  /** Visible text (innerText), capped. Kept for the analysis and short evidence excerpts; never stored. */
  text: string;
  favicon: { url: string | null; sha256: string | null; bytes: number | null; contentType: string | null } | null;
  forms: CaptureForm[];
  scripts: CaptureScript[];
  iframes: CaptureIframe[];
  links: { total: number; externalHosts: string[] };
  requests: CaptureRequest[];
  /** Every host the browser contacted (requests + resource timing), deduplicated, capped. */
  hosts: string[];
  downloads: CaptureDownload[];
  /** TLS certificate details are not exposed by BrowserQL: always null, shown as a step. */
  tls: null;
  truncated: string[];
}

/* ------------------------------------------------------------------ helpers */

type Raw = Record<string, unknown>;
const obj = (v: unknown): Raw => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Raw) : {});
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const str = (v: unknown, max: number): string => (typeof v === 'string' ? v.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').slice(0, max) : '');
const strOrNull = (v: unknown, max: number): string | null => str(v, max) || null;
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : typeof v === 'string' && /^\d{1,9}$/.test(v) ? Number(v) : null);
const sha = (v: unknown): string | null => (typeof v === 'string' && /^[a-f0-9]{64}$/i.test(v) ? v.toLowerCase() : null);

/** An absolute http(s) URL without credentials or fragment, or null. */
export function webUrl(raw: unknown, base?: string): string | null {
  if (typeof raw !== 'string' || !raw.trim() || raw.length > 4096) return null;
  try {
    const u = base ? new URL(raw.trim(), base) : new URL(raw.trim());
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    u.username = '';
    u.password = '';
    u.hash = '';
    return u.href.slice(0, 2048);
  } catch {
    return null;
  }
}

/**
 * A URL seen inside the interactive live session, reduced to scheme + host + path. The query and fragment are dropped
 * because after a form submit (GET) they carry what the analyst typed in the remote browser, which is never stored.
 */
export function liveSessionUrl(raw: unknown): string | null {
  const u = webUrl(raw);
  if (!u) return null;
  try {
    const x = new URL(u);
    x.search = '';
    x.hash = '';
    return x.href;
  } catch {
    return null;
  }
}

/**
 * A capture of the page as it is after the analyst used the live view: every URL reduced to scheme + host + path (a GET
 * form submit or a search request carries what was typed in its query) and the visible text dropped (the page may echo
 * what was typed). Used for the URL Sandbox's final re-analysis, never for the first load.
 */
export function reduceLiveCapture(c: PageCapture): PageCapture {
  const r = (u: string | null): string | null => (u === null ? null : liveSessionUrl(u));
  return {
    ...c,
    requestedUrl: r(c.requestedUrl) ?? '',
    finalUrl: r(c.finalUrl),
    documents: c.documents.map((d) => ({ ...d, url: r(d.url) ?? '' })),
    metaRefresh: c.metaRefresh ? { ...c.metaRefresh, url: r(c.metaRefresh.url) } : null,
    canonical: r(c.canonical),
    favicon: c.favicon ? { ...c.favicon, url: r(c.favicon.url) } : null,
    forms: c.forms.map((f) => ({ ...f, actionUrl: r(f.actionUrl) })),
    scripts: c.scripts.map((x) => ({ ...x, src: r(x.src) })),
    iframes: c.iframes.map((x) => ({ ...x, src: r(x.src) })),
    requests: c.requests.map((x) => ({ ...x, url: r(x.url) ?? '' })),
    downloads: c.downloads.map((x) => ({ ...x, url: r(x.url) ?? '' })),
    text: '',
  };
}

export const hostOf = (url: string | null): string | null => {
  if (!url) return null;
  try {
    const h = new URL(url).hostname.replace(/^\[|\]$/g, '');
    return normalizeHostname(h) ?? (/^[0-9a-f:.]+$/i.test(h) ? h : null);
  } catch {
    return null;
  }
};

export async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  const d = await crypto.subtle.digest('SHA-256', bytes as Uint8Array<ArrayBuffer>);
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

const CARD = /(^|[^a-z])(cc-?(number|num|csc|exp)|card.?(number|num|no)|cardnumber|cvv|cvc|csc|security.?code|expir)/i;
const OTP = /(^|[^a-z])(otp|one.?time|2fa|mfa|totp|sms.?code|verification.?code|auth.?code|passcode|pin)([^a-z]|$)/i;

function inputOf(raw: unknown): CaptureInput & { placeholder: string } {
  const r = obj(raw);
  return {
    tag: str(r.tag, 12).toLowerCase() || 'input',
    type: str(r.type, 30).toLowerCase() || 'text',
    name: strOrNull(r.name, 80),
    autocomplete: strOrNull(r.autocomplete, 40),
    placeholder: str(r.placeholder, 80),
  };
}

function formOf(raw: Raw, pageUrl: string | null, pageReg: string | null, real: boolean, truncated: Set<string>): CaptureForm {
  const actionAttr = typeof raw.action === 'string' ? raw.action.trim() : '';
  const scripted = /^\s*(javascript|data|blob|vbscript):/i.test(actionAttr);
  const actionUrl = !real ? null : actionAttr ? webUrl(actionAttr, pageUrl ?? undefined) : pageUrl;
  const actionHost = hostOf(actionUrl);
  let actionPath: string | null = null;
  if (actionUrl) actionPath = new URL(actionUrl).pathname.slice(0, 200);
  const m = str(raw.method, 10).toLowerCase();
  const all = arr(raw.inputs);
  if (all.length > CAPTURE_LIMITS.inputsPerForm) truncated.add(`form inputs (over ${CAPTURE_LIMITS.inputsPerForm} in one form)`);
  const parsed = all.slice(0, CAPTURE_LIMITS.inputsPerForm).map(inputOf);
  const label = (i: ReturnType<typeof inputOf>) => `${i.name ?? ''} ${i.autocomplete ?? ''} ${i.placeholder}`;
  return {
    actionUrl, actionHost, actionPath,
    method: m === 'post' ? 'post' : m === 'dialog' ? 'dialog' : m === '' || m === 'get' ? 'get' : 'other',
    crossSite: !!(actionHost && pageReg && registrableOf(actionHost) !== pageReg),
    scriptedAction: real && (scripted || (!!actionAttr && !actionUrl)),
    inputs: parsed.filter((i) => i.type !== 'hidden').map(({ placeholder: _p, ...i }) => i),
    hiddenNames: [...new Set(parsed.filter((i) => i.type === 'hidden' && i.name).map((i) => i.name!))].slice(0, 30),
    hasPassword: parsed.some((i) => i.type === 'password' || /current-password|new-password/.test(i.autocomplete ?? '')),
    hasCard: parsed.some((i) => CARD.test(label(i))),
    hasOtp: parsed.some((i) => OTP.test(label(i)) || i.autocomplete === 'one-time-code'),
    hasEmail: parsed.some((i) => i.type === 'email' || /(^|[^a-z])(e-?mail|username|login|userid)([^a-z]|$)/i.test(label(i))),
    real,
  };
}

/* ------------------------------------------------------------------ sanitiser */

/** The BrowserQL data object for the capture mutation (every field optional: a failed step is null). */
export interface CaptureBqlData {
  goto?: { status?: unknown; url?: unknown } | null;
  responses?: unknown;
  extract?: { value?: unknown } | null;
  rawhtml?: { html?: unknown } | null;
}

export interface SanitizedCapture {
  capture: PageCapture;
  /** In memory only, for the analysis rules: index into capture.scripts → source text. Never returned or stored. */
  scriptSources: Map<number, string>;
  /** Raw HTML, only when it was asked for, capped. */
  rawHtml: string | null;
}

export async function sanitizeCapture(requestedUrl: string, data: CaptureBqlData, opts: { keepRawHtml?: boolean } = {}): Promise<SanitizedCapture> {
  const truncated = new Set<string>();
  const cap = <T>(list: T[], n: number, what: string): T[] => {
    if (list.length > n) truncated.add(`${what} (kept ${n} of ${list.length})`);
    return list.slice(0, n);
  };

  let ex: Raw = {};
  const exValue = data.extract?.value;
  if (typeof exValue === 'string' && exValue.length <= 4_000_000) {
    try { ex = obj(JSON.parse(exValue)); } catch { truncated.add('page extraction (unreadable result)'); }
  } else if (typeof exValue === 'string') truncated.add('page extraction (result too large)');

  const finalUrl = webUrl(ex.url) ?? webUrl(data.goto?.url) ?? null;
  const finalHost = hostOf(finalUrl);
  const pageReg = registrableOf(finalHost);

  /* network: document chain, requests, downloads, headers of the final document */
  const responses = arr(data.responses).map(obj);
  if (responses.length > CAPTURE_LIMITS.requests) truncated.add(`network responses (kept ${CAPTURE_LIMITS.requests} of ${responses.length})`);
  const requests: CaptureRequest[] = [];
  const downloads: CaptureDownload[] = [];
  // Every `document` response, frames included (Chromium reports iframe navigations as documents too); the main chain
  // is picked out of these below.
  const docResponses: { url: string; status: number | null; headers: { name: string; value: string }[]; location: string | null }[] = [];
  for (const r of responses.slice(0, CAPTURE_LIMITS.requests)) {
    const url = webUrl(r.url);
    const host = hostOf(url);
    if (!url || !host) continue;
    const type = str(r.type, 24).toLowerCase() || 'other';
    const status = num(r.status);
    requests.push({ url, host, type, method: str(r.method, 10).toUpperCase() || 'GET', status });
    const headers = arr(r.headers).map(obj).slice(0, CAPTURE_LIMITS.headers).map((h) => ({ name: str(h.name, 80).toLowerCase(), value: str(h.value, 600) })).filter((h) => h.name);
    const get = (n: string) => headers.find((h) => h.name === n)?.value ?? null;
    if (type === 'document') docResponses.push({ url, status, headers, location: get('location') });
    const disposition = get('content-disposition') ?? '';
    const ctype = get('content-type')?.split(';')[0].trim().toLowerCase() ?? null;
    if (/attachment/i.test(disposition) || (ctype && /^application\/(octet-stream|x-msdownload|x-dosexec|x-msdos-program|vnd\.microsoft\.portable-executable|x-msi|java-archive|vnd\.android\.package-archive|zip|x-zip-compressed|x-rar-compressed|x-7z-compressed|x-iso9660-image)$/.test(ctype))) {
      if (downloads.length < CAPTURE_LIMITS.downloads) {
        const fn = disposition.match(/filename\*?=(?:UTF-8'')?"?([^";]{1,200})/i)?.[1] ?? null;
        downloads.push({ url, host, fileName: fn ? str(decodeURIComponentSafe(fn), 200) : null, contentType: ctype, bytes: num(get('content-length')) });
      } else truncated.add(`downloads (over ${CAPTURE_LIMITS.downloads})`);
    }
  }
  const { documents, main } = mainDocumentChain(webUrl(requestedUrl) ?? requestedUrl, finalUrl, docResponses, truncated);
  // Status, security headers and cookies come from the main document that matches the final URL, never from a frame.
  const finalHeaders = main?.headers ?? [];
  // Fall back to the goto status / URL when the response list was not available.
  if (!documents.length && finalUrl) documents.push({ url: finalUrl, status: num(data.goto?.status) });

  const resourceHosts = arr(ex.resources).slice(0, 1000).map((r) => hostOf(webUrl(obj(r).u))).filter((h): h is string => !!h);
  const allHosts = [...new Set([...requests.map((r) => r.host), ...resourceHosts, ...(finalHost ? [finalHost] : [])])];
  const hosts = cap(allHosts, CAPTURE_LIMITS.hosts, 'contacted hosts');

  const getHeader = (n: string) => finalHeaders.find((h) => h.name === n)?.value ?? null;
  const securityHeaders = finalHeaders.length
    ? (() => { const a = auditSecurityHeaders(getHeader, finalUrl?.startsWith('https:') ?? false); return { grade: a.grade, score: a.score, missing: a.checks.filter((c) => c.status === 'missing').map((c) => c.header) }; })()
    : null;
  const cookies = parseSetCookie(finalHeaders.filter((h) => h.name === 'set-cookie').map((h) => h.value).slice(0, 20))
    .map((c) => ({ name: c.name.slice(0, 80), secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite?.slice(0, 10) ?? null }));

  /* document structure */
  const meta = cap(arr(ex.meta).map(obj).map((m) => ({ name: str(m.name, 80).toLowerCase(), content: str(m.content, 500) })).filter((m) => m.name), CAPTURE_LIMITS.meta, 'meta tags');
  const refresh = meta.find((m) => m.name === 'refresh');
  let metaRefresh: PageCapture['metaRefresh'] = null;
  if (refresh) {
    const mm = refresh.content.match(/^\s*(\d{1,6})\s*(?:[;,]\s*(?:url\s*=\s*)?['"]?([^'"]*)['"]?)?/i);
    if (mm) metaRefresh = { seconds: Number(mm[1]), url: mm[2] ? webUrl(mm[2], finalUrl ?? undefined) : null };
  }

  const formsRaw = arr(ex.forms).map(obj);
  const forms = cap(formsRaw, CAPTURE_LIMITS.forms, 'forms').map((f) => formOf(f, finalUrl, pageReg, true, truncated));
  const orphans = arr(ex.orphanInputs);
  if (orphans.length) forms.push(formOf({ inputs: orphans.slice(0, CAPTURE_LIMITS.orphanInputs), method: 'other' }, finalUrl, pageReg, false, truncated));

  const scriptSources = new Map<number, string>();
  const scripts: CaptureScript[] = [];
  let scriptBytes = 0;
  const scriptsRaw = cap(arr(ex.scripts).map(obj), CAPTURE_LIMITS.scripts, 'scripts');
  for (const s of scriptsRaw) {
    const inline = s.inline === true;
    const src = inline ? null : webUrl(s.src);
    const text = typeof s.text === 'string' ? s.text : null;
    let kept: string | null = null;
    if (text !== null) {
      if (text.length > CAPTURE_LIMITS.scriptBytes) truncated.add(`script source (one over ${CAPTURE_LIMITS.scriptBytes / 1024} KB, analysed in part)`);
      kept = text.slice(0, CAPTURE_LIMITS.scriptBytes);
      if (scriptBytes + kept.length > CAPTURE_LIMITS.scriptBytesTotal) {
        truncated.add(`script sources (over ${CAPTURE_LIMITS.scriptBytesTotal / 1024} KB in total, the rest not analysed)`);
        kept = null;
      } else scriptBytes += kept.length;
    }
    const idx = scripts.length;
    scripts.push({ src, host: hostOf(src), inline, bytes: num(s.bytes) ?? text?.length ?? 0, sha256: text !== null ? await sha256Hex(text) : null, flags: [], available: kept !== null });
    if (kept !== null) scriptSources.set(idx, kept);
  }

  const iframes = cap(arr(ex.iframes).map(obj), CAPTURE_LIMITS.iframes, 'iframes').map((f): CaptureIframe => {
    const src = webUrl(f.src);
    const w = num(f.w), h = num(f.h);
    return { src, host: hostOf(src), width: w, height: h, sandboxed: f.sandbox === true, hidden: f.hidden === true || (w !== null && h !== null && (w <= 2 || h <= 2)) };
  });

  const linkObj = obj(ex.links);
  const linkHosts = arr(linkObj.hosts).map((h) => hostOf(webUrl(`https://${str(h, 260)}/`))).filter((h): h is string => !!h && registrableOf(h) !== pageReg);
  const fav = obj(ex.favicon);
  const favUrl = webUrl(fav.url);

  // The DOM hash is computed in the page (cheap, no HTML transfer) unless the raw HTML was fetched, which is preferred.
  let domSha256: string | null = sha(ex.domSha256);
  let domBytes = num(ex.domBytes) ?? 0;
  let rawHtml: string | null = null;
  const html = data.rawhtml?.html;
  if (typeof html === 'string') {
    domBytes = html.length;
    domSha256 = await sha256Hex(html);
    if (opts.keepRawHtml) {
      // Capped in UTF-8 bytes, like saveRawHtml on the device, so a capture that fits here also fits there.
      const bytes = new TextEncoder().encode(html);
      if (bytes.length > CAPTURE_LIMITS.rawHtmlBytes) {
        truncated.add(`raw HTML (kept the first ${CAPTURE_LIMITS.rawHtmlBytes / 1000} KB)`);
        // Cut on a character boundary: back off continuation bytes (10xxxxxx) so no character is split.
        let end = CAPTURE_LIMITS.rawHtmlBytes;
        while (end > 0 && (bytes[end] & 0xc0) === 0x80) end--;
        rawHtml = new TextDecoder().decode(bytes.subarray(0, end));
      } else rawHtml = html;
    }
  }

  const textAll = typeof ex.text === 'string' ? ex.text : '';
  if (textAll.length > CAPTURE_LIMITS.textChars) truncated.add(`visible text (kept ${CAPTURE_LIMITS.textChars} characters)`);
  if (ex.truncated === true) truncated.add('page extraction (the page is larger than the in-browser limits)');

  const capture: PageCapture = {
    requestedUrl, finalUrl, finalHost, status: main?.status ?? documents[documents.length - 1]?.status ?? num(data.goto?.status),
    documents, title: str(ex.title, CAPTURE_LIMITS.title).replace(/\s+/g, ' ').trim(), lang: strOrNull(ex.lang, 20),
    meta, metaRefresh, canonical: webUrl(ex.canonical),
    // Cookie values are session material of whoever visits the page: only the cookie name is kept.
    headers: finalHeaders.map((h) => (h.name === 'set-cookie' ? { name: h.name, value: `${h.value.split('=')[0].slice(0, 80)}=[value removed]` } : h)),
    securityHeaders, cookies,
    domSha256, domBytes, text: str(textAll, CAPTURE_LIMITS.textChars),
    favicon: favUrl || sha(fav.sha256) ? { url: favUrl, sha256: sha(fav.sha256), bytes: num(fav.bytes), contentType: strOrNull(fav.type, 80) } : null,
    forms, scripts, iframes,
    links: { total: num(linkObj.total) ?? 0, externalHosts: cap([...new Set(linkHosts)], CAPTURE_LIMITS.linkHosts, 'linked hosts') },
    requests, hosts, downloads, tls: null, truncated: [...truncated],
  };
  return { capture, scriptSources, rawHtml };
}

/**
 * The main-frame redirect chain out of all document responses: starting at the requested URL, a document response
 * belongs to it only if it is the next expected URL (the requested one, then each hop's Location), in order. Document
 * responses that are not on the chain are frames (iframe navigations): they stay in the request list (loads_from) and
 * never become redirects. `main` is the response for the final URL (a later client-side navigation included), else the
 * end of the chain; its status and headers describe the page.
 */
export function mainDocumentChain<T extends { url: string; status: number | null; location: string | null }>(requestedUrl: string, finalUrl: string | null, docs: T[], truncated: Set<string>): { documents: CaptureHop[]; main: T | null } {
  const chain: T[] = [];
  let expected: string | null = requestedUrl;
  let from = 0;
  while (expected && chain.length < CAPTURE_LIMITS.documents) {
    const i = docs.findIndex((d, k) => k >= from && d.url === expected);
    if (i < 0) break;
    const d = docs[i];
    chain.push(d);
    from = i + 1;
    expected = d.status !== null && d.status >= 300 && d.status < 400 && d.location ? webUrl(d.location, d.url) : null;
    if (expected === d.url) break;
  }
  if (expected && chain.length >= CAPTURE_LIMITS.documents && docs.slice(from).some((d) => d.url === expected)) truncated.add(`document responses (over ${CAPTURE_LIMITS.documents})`);
  const end = chain[chain.length - 1] ?? null;
  let main: T | null = finalUrl ? [...chain].reverse().find((d) => d.url === finalUrl) ?? null : null;
  if (!main && finalUrl) {
    // A client-side navigation after the chain: the last document response for the final URL (not added to the chain,
    // so the graph shows it as an in-page redirect).
    for (let k = docs.length - 1; k >= from; k--) if (docs[k].url === finalUrl) { main = docs[k]; break; }
  }
  main ??= end;
  return { documents: chain.map((d) => ({ url: d.url, status: d.status })), main };
}

function decodeURIComponentSafe(s: string): string {
  try { return decodeURIComponent(s); } catch { return s; }
}

/* ------------------------------------------------------------------ API result */

export interface SandboxQuota { remaining: number | null; limit: number | null; unit: 'units' }
export interface SandboxScreenshot { dataUri: string; mime: string; width: number; height: number; bytes: number; takenAt: string; pageUrl: string | null }

/**
 * captured: the page was rendered and analysed. skipped: nothing was started (not configured, budget or per-client limit).
 * busy: Browserless refused (both browser slots in use, or the month's units spent). failed: the capture went wrong.
 */
export type SandboxStatus = 'captured' | 'skipped' | 'busy' | 'failed';

export interface SandboxCaptureResult {
  status: SandboxStatus;
  /** Why it was not captured, shown as is. */
  reason: string | null;
  url: string;
  capturedAt: string;
  capture: PageCapture | null;
  signals: UrlSignal[];
  screenshot: SandboxScreenshot | null;
  /** Every step, including skipped and failed ones. */
  providers: ProviderStatus[];
  trace: { hops: UrlTraceHop[]; finalUrl: string | null; error?: string } | null;
  /**
   * Whether the capture's browser was confirmed closed (CDP Browser.close acknowledged) as soon as the analysis data was
   * back; false when it could not be confirmed (Browserless then ends it at its short keep-alive); null when no browser
   * was started (skipped, refused) or, in a URL Sandbox session, while the browser runs on for the live view.
   */
  closed: boolean | null;
  quota: SandboxQuota | null;
  /** Only when the analyst asked to keep raw HTML on this device; hostile text, shown escaped only. */
  rawHtml: string | null;
}

export interface SandboxLiveResult {
  status: SandboxStatus;
  reason: string | null;
  /** The interactive Live URL (a short-lived bearer link with a viewer id, never the API token). Never stored or logged. */
  liveUrl: string | null;
  /** Epoch ms (server clock): when the link stops working and when the browser itself ends. */
  linkExpiresAt: number | null;
  expiresAt: number | null;
  /** The same two, as ms from the moment the Worker answered (count down from the app's own receipt time). */
  linkExpiresInMs: number | null;
  expiresInMs: number | null;
  handle: string | null;
  providers: ProviderStatus[];
  quota: SandboxQuota | null;
  /** Seconds until this client may start another fresh live browser (its current one still runs); null otherwise. */
  retryAfter: number | null;
  /**
   * The analysis of the first page load, from the same browser the live view shows (one session, one visit). Its
   * `providers` are the same steps as the top-level ones. null when the session did not start.
   */
  analysis: SandboxCaptureResult | null;
}

export interface SandboxSnapshotResult {
  screenshot: SandboxScreenshot | null;
  pageUrl: string | null;
  handle: string | null;
  expiresAt: number | null;
  reason: string | null;
  /** With `analyse`: the page as it is now, re-analysed on the same browser (URLs reduced, see reduceLiveCapture). */
  analysis?: SandboxCaptureResult | null;
}
export interface SandboxEndResult { closed: boolean; reason: string | null }
