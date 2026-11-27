/**
 * Rendered-page capture: the data model and the sanitiser that turns what Browserless returned into it (pure).
 *
 * Everything that comes back from the remote browser was produced by the page under investigation, so it is hostile
 * input: the in-page extraction script runs inside that page and a page can tamper with any API it uses. The sanitiser
 * therefore re-validates every value: URLs must parse as http(s), hosts are canonicalised, strings and lists are capped,
 * hashes must be 64 hex characters. Whatever had to be cut is listed in `truncated` so it is shown, never silently lost.
 *
 * Nothing here renders, executes or fetches anything. Script sources are returned separately (`scripts`) for the
 * analysis rules, in memory only: they are never part of the capture that leaves the Worker (no inventory, no hashes;
 * only the findings and the derived identity indicators do).
 */
import { normalizeHostname } from './domain';
import { parseSetCookie } from './security';
import { registrableOf } from './phishing/domains';
import { MS_KIT_NAMES } from './oauthMs';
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
  /**
   * Visible text, in reading order. 32,000 characters (was 20,000): kit pages often put cookie banners, menus and
   * boilerplate before the lure, and device-code / ConsentFix instructions sit near the end. It is about 32 KB of the
   * extraction JSON (limit 4 MB), and every text rule is a linear regex scan, so the Worker CPU cost stays small.
   */
  textChars: 32_000,
  title: 300,
  downloads: 20,
  headings: 40,
  headingChars: 200,
  actions: 150,
  actionText: 160,
  labels: 80,
  labelChars: 120,
  images: 60,
  noscriptChars: 2_000,
  /** Visible code / pre / blockquote / q / kbd / samp texts (300 characters each) and the code-shaped tokens in them. */
  quoted: 40,
  quotedChars: 300,
  quotedCodes: 60,
  kit: 20,
  identityUrls: 30,
  /** Raw HTML handed back only when the analyst asked to keep it (raw-HTML toggle). */
  rawHtmlBytes: 1_000_000,
} as const;

export interface CaptureInput {
  tag: string; type: string; name: string | null; autocomplete: string | null;
  /** Placeholder and associated label text (never the field's value). */
  placeholder?: string; label?: string;
}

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

/** One script source, in Worker memory only, for the rules. Never returned, stored or hashed. */
export interface ScriptSource { inline: boolean; src: string | null; host: string | null; text: string }
export interface CaptureIframe { src: string | null; host: string | null; hidden: boolean; width: number | null; height: number | null; sandboxed: boolean }
export interface CaptureRequest { url: string; host: string; type: string; method: string; status: number | null }
export interface CaptureDownload { url: string; host: string; fileName: string | null; contentType: string | null; bytes: number | null }
export interface CaptureHop { url: string; status: number | null }

/** A clickable thing on the page: a link, a button, an element with an onclick navigation or a data-* URL. */
export interface PageAction {
  kind: 'link' | 'button' | 'onclick' | 'data';
  /** Visible text (or aria-label / value of a submit button), capped. */
  text: string;
  /** Where it goes: absolute http(s) URL, or null (javascript:, unreadable). */
  target: string | null;
  targetHost: string | null;
  visible: boolean;
}
/** An image as the page names it. Never fetched, rendered or linked. */
export interface PageImage { alt: string; title: string; file: string | null; host: string | null; width: number | null; height: number | null; dataUri: boolean }
/** Derived in the Worker from script sources (the sources themselves are dropped). */
export interface IdentityIndicators {
  /** Microsoft identity URLs (authorize, devicecode, devicelogin …) found in script text. */
  urls: string[];
  clientIds: string[];
  clipboardWrite: boolean;
  opensIdentityWindow: boolean;
  navigatesToIdentity: boolean;
  /** Microsoft sign-in kit names (flowToken, i0116 …) found in script text. */
  kitStrings: string[];
}
/** What the rendered page shows and does, beyond forms: the content the rules read like an analyst reads a screenshot. */
export interface PageContent {
  headings: string[];
  actions: PageAction[];
  labels: string[];
  noscript: string;
  images: PageImage[];
  /**
   * Visible text the page shows as code, preformatted output or a quotation (pre, code, blockquote, q, kbd, samp, tt),
   * and the 9-character code-shaped tokens inside them. Only used to keep quoted examples out of the conclusive tier.
   */
  quoted: string[];
  quotedCodes: string[];
  /** Microsoft sign-in element ids / field names present in the DOM. */
  kit: string[];
  identity: IdentityIndicators;
  /**
   * What the extraction's behaviour block saw on the rendered page: booleans, counts and short page-drawn strings only.
   * Field values and the e-mail address are compared inside the page and never leave it. Absent on older captures.
   */
  behaviour?: PageBehaviour;
}

/** The behaviour block (worker/_lib/pageExtract.ts), re-validated by behaviourOf. */
export interface PageBehaviour {
  /** Fixed, near-full-viewport elements with a high z-index (overlays drawn over the page). */
  overlays: number;
  /** Leaf elements whose own text is a bare URL; `windowLike` when drawn inside a floating box holding a form or frame. */
  urlBars: { text: string; windowLike: boolean }[];
  fullscreen: boolean;
  historyLength: number | null;
  contextMenuBlocked: boolean;
  /** Which of CAPTCHA_SELECTORS matched (never a page-chosen string). */
  captcha: string[];
  /** `a[download][href^="blob:"]` and `a[href^="data:application/"]` links. */
  blobDownloads: number;
  htmlChars: number | null;
  /** An e-mail address is in the URL's fragment or query (plain or base64) … */
  emailInUrl: boolean;
  /** … and is pre-filled into an input … */
  emailPrefilled: boolean;
  /** … or shown in the page text. */
  emailShown: boolean;
}

export const CAPTCHA_SELECTORS = ['iframe[src*="challenges.cloudflare.com"]', '.cf-turnstile', 'iframe[src*="hcaptcha.com"]', '.h-captcha', 'iframe[src*="/recaptcha/"]', '.g-recaptcha'] as const;
export const emptyBehaviour = (): PageBehaviour => ({ overlays: 0, urlBars: [], fullscreen: false, historyLength: null, contextMenuBlocked: false, captcha: [], blobDownloads: 0, htmlChars: null, emailInUrl: false, emailPrefilled: false, emailShown: false });

export const emptyIdentity = (): IdentityIndicators => ({ urls: [], clientIds: [], clipboardWrite: false, opensIdentityWindow: false, navigatesToIdentity: false, kitStrings: [] });
export const emptyPage = (): PageContent => ({ headings: [], actions: [], labels: [], noscript: '', images: [], quoted: [], quotedCodes: [], kit: [], identity: emptyIdentity() });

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
  cookies: { name: string; secure: boolean; httpOnly: boolean; sameSite: string | null }[];
  /** Visible text (innerText, reading order), capped. For the analysis, evidence excerpts and "What the page says"; never stored. */
  text: string;
  favicon: { url: string | null; sha256: string | null; bytes: number | null; contentType: string | null } | null;
  forms: CaptureForm[];
  page: PageContent;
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
    // Text the page shows after the analyst typed may echo what was typed: only the derived indicators stay.
    page: {
      ...c.page, headings: [], labels: [], noscript: '', actions: [], quoted: [], quotedCodes: [], identity: { ...c.page.identity, urls: c.page.identity.urls.map((u) => r(u) ?? '').filter(Boolean) },
      // A drawn address bar is page text: keep scheme + host + path only, like every other live-session URL.
      ...(c.page.behaviour ? { behaviour: { ...c.page.behaviour, urlBars: c.page.behaviour.urlBars.map((b) => ({ ...b, text: b.text.split(/[?#]/)[0] })) } } : {}),
    },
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

function inputOf(raw: unknown): CaptureInput & { placeholder: string; label: string } {
  const r = obj(raw);
  return {
    tag: str(r.tag, 12).toLowerCase() || 'input',
    type: str(r.type, 30).toLowerCase() || 'text',
    name: strOrNull(r.name, 80),
    autocomplete: strOrNull(r.autocomplete, 40),
    placeholder: str(r.placeholder, 80).replace(/\s+/g, ' ').trim(),
    label: str(r.label, 120).replace(/\s+/g, ' ').trim(),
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
  const label = (i: ReturnType<typeof inputOf>) => `${i.name ?? ''} ${i.autocomplete ?? ''} ${i.placeholder} ${i.label}`;
  return {
    actionUrl, actionHost, actionPath,
    method: m === 'post' ? 'post' : m === 'dialog' ? 'dialog' : m === '' || m === 'get' ? 'get' : 'other',
    crossSite: !!(actionHost && pageReg && registrableOf(actionHost) !== pageReg),
    scriptedAction: real && (scripted || (!!actionAttr && !actionUrl)),
    inputs: parsed.filter((i) => i.type !== 'hidden').map(({ placeholder, label: lab, ...i }) => ({ ...i, ...(placeholder ? { placeholder } : {}), ...(lab ? { label: lab } : {}) })),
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
  /** In memory only, for the analysis rules: the readable script sources. Never returned, stored or hashed. */
  scripts: ScriptSource[];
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
  // Status and cookies come from the main document that matches the final URL, never from a frame.
  const finalHeaders = main?.headers ?? [];
  // Fall back to the goto status / URL when the response list was not available.
  if (!documents.length && finalUrl) documents.push({ url: finalUrl, status: num(data.goto?.status) });

  const resourceHosts = arr(ex.resources).slice(0, 1000).map((r) => hostOf(webUrl(obj(r).u))).filter((h): h is string => !!h);
  const allHosts = [...new Set([...requests.map((r) => r.host), ...resourceHosts, ...(finalHost ? [finalHost] : [])])];
  const hosts = cap(allHosts, CAPTURE_LIMITS.hosts, 'contacted hosts');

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

  const scripts: ScriptSource[] = [];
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
    if (kept !== null) scripts.push({ src, host: hostOf(src), inline, text: kept });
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

  let rawHtml: string | null = null;
  const html = data.rawhtml?.html;
  if (typeof html === 'string') {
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
    cookies,
    text: str(textAll, CAPTURE_LIMITS.textChars),
    favicon: favUrl || sha(fav.sha256) ? { url: favUrl, sha256: sha(fav.sha256), bytes: num(fav.bytes), contentType: strOrNull(fav.type, 80) } : null,
    forms, page: { ...pageOf(obj(ex.page), finalUrl, truncated), behaviour: behaviourOf(obj(ex.behaviour)) }, iframes,
    links: { total: num(linkObj.total) ?? 0, externalHosts: cap([...new Set(linkHosts)], CAPTURE_LIMITS.linkHosts, 'linked hosts') },
    requests, hosts, downloads, tls: null, truncated: [...truncated],
  };
  return { capture, scripts, rawHtml };
}

/** Navigation targets named in an onclick attribute (location = '…', location.replace('…'), window.open('…')). */
const ONCLICK_NAV = /(?:location(?:\.href)?\s*=\s*|location\.(?:replace|assign)\s*\(\s*|window\.open\s*\(\s*|open\s*\(\s*)['"`]([^'"`]{1,2048})['"`]/i;
const oneLine = (v: unknown, n: number): string => str(v, n * 2).replace(/\s+/g, ' ').trim().slice(0, n);

/** The page-content block, re-validated field by field (the onclick text is read for its target and dropped). */
function pageOf(raw: Raw, pageUrl: string | null, truncated: Set<string>): PageContent {
  const L = CAPTURE_LIMITS;
  const capList = <T>(list: unknown[], n: number, what: string): unknown[] => {
    if (list.length > n) truncated.add(`${what} (kept ${n} of ${list.length})`);
    return list.slice(0, n) as T[];
  };
  const headings = capList(arr(raw.headings), L.headings, 'headings').map((h) => oneLine(h, L.headingChars)).filter(Boolean);
  const labels = capList(arr(raw.labels), L.labels, 'labels').map((h) => oneLine(h, L.labelChars)).filter(Boolean);
  const actions: PageAction[] = capList(arr(raw.actions), L.actions, 'links and buttons').map(obj).map((a) => {
    const k = str(a.k, 10);
    const kind: PageAction['kind'] = k === 'button' ? 'button' : k === 'onclick' ? 'onclick' : k === 'data' ? 'data' : 'link';
    const onclick = typeof a.oc === 'string' ? a.oc.slice(0, 600) : '';
    const fromClick = onclick.match(ONCLICK_NAV)?.[1] ?? null;
    const target = webUrl(typeof a.h === 'string' ? a.h : '', pageUrl ?? undefined) ?? (fromClick ? webUrl(fromClick, pageUrl ?? undefined) : null) ?? webUrl(typeof a.d === 'string' ? a.d : '', pageUrl ?? undefined);
    return { kind: fromClick && kind === 'button' ? 'onclick' : kind, text: oneLine(a.t, L.actionText), target, targetHost: hostOf(target), visible: a.v !== false };
  }).filter((a) => a.text || a.target);
  const images: PageImage[] = capList(arr(raw.images), L.images, 'images').map(obj).map((i) => {
    const src = typeof i.src === 'string' ? i.src.slice(0, 4096) : '';
    const dataUri = /^\s*data:/i.test(src);
    const u = dataUri ? null : webUrl(src, pageUrl ?? undefined);
    let file: string | null = null;
    if (u) { try { file = decodeURIComponentSafe(new URL(u).pathname.split('/').pop() ?? '').slice(0, 120) || null; } catch { file = null; } }
    return { alt: oneLine(i.alt, 200), title: oneLine(i.title, 200), file, host: hostOf(u), width: num(i.w), height: num(i.h), dataUri };
  });
  // Only names from the known kit list are accepted, compared whole (never cut first).
  const kit = [...new Set(capList(arr(raw.kit), L.kit, 'sign-in kit names').filter((k): k is string => typeof k === 'string' && MS_KIT_NAMES.includes(k)))];
  const quoted = capList(arr(raw.quoted), L.quoted, 'quoted or code text').map((q) => oneLine(q, L.quotedChars)).filter(Boolean);
  const quotedCodes = [...new Set(arr(raw.quotedCodes).slice(0, L.quotedCodes).filter((t): t is string => typeof t === 'string' && /^[A-Z0-9]{9}$/.test(t)))];
  return { headings, actions, labels, noscript: oneLine(raw.noscript, L.noscriptChars), images, quoted, quotedCodes, kit, identity: emptyIdentity() };
}

/** The behaviour block, re-validated: booleans must be true, counts are capped, strings are one line and short. */
export function behaviourOf(raw: Raw): PageBehaviour {
  const bool = (v: unknown) => v === true;
  const small = (v: unknown, max: number) => Math.max(0, Math.min(num(v) ?? 0, max));
  return {
    overlays: small(raw.overlays, 50),
    urlBars: arr(raw.urlBars).slice(0, 5).map(obj).map((b) => ({ text: oneLine(b.text, 200), windowLike: bool(b.windowLike) })).filter((b) => b.text),
    fullscreen: bool(raw.fullscreen),
    historyLength: num(raw.historyLength) === null ? null : small(raw.historyLength, 1000),
    contextMenuBlocked: bool(raw.contextMenuBlocked),
    // Only the selectors this code asked about: a page cannot inject its own strings here.
    captcha: [...new Set(arr(raw.captcha).filter((s): s is string => typeof s === 'string' && (CAPTCHA_SELECTORS as readonly string[]).includes(s)))],
    blobDownloads: small(raw.blobDownloads, 100),
    htmlChars: num(raw.htmlChars) === null ? null : small(raw.htmlChars, 100_000_000),
    emailInUrl: bool(raw.emailInUrl), emailPrefilled: bool(raw.emailPrefilled), emailShown: bool(raw.emailShown),
  };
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

/* ------------------------------------------------------------------ machine translation */

/**
 * The page's visible text machine-translated to English for the wording rules (Worker: Azure Translator through
 * translateForAnalysis, the same path as the phishing and File pages). Returned with the capture so the analyst can
 * read what the rules read; never stored (the saved record is an allow-list) and never logged.
 */
export interface PageTranslation {
  status: 'not_needed' | 'translated' | 'unavailable' | 'unsupported';
  language: { code: string | null; name: string };
  engine?: 'azure' | 'browser';
  partial: boolean;
  /** Plain-language account: what was translated, by whom, or why not. */
  detail: string;
  /** The English text, when status is 'translated'. Hostile page content: shown as plain text only. */
  text: string | null;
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
  /** The page's text machine-translated for the wording rules (absent when not attempted, e.g. the live re-analysis). */
  translation?: PageTranslation | null;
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
