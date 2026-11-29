/**
 * URL extraction from an e-mail: plain text, HTML anchors, image links, forms, image maps and analyst-supplied URLs.
 * Keeps what the reader SEES (anchor text) next to where the link GOES, because that gap is the classic phishing trick,
 * and unwraps security-gateway rewrites (Safe Links, Proofpoint, ...) so the real destination is what gets investigated.
 */
import { refang } from '../domain';
import { parseTargetUrl } from '../url';
import { decodeEntities, eachTag, htmlToText, parseAttrs } from './html';
import { isPlatformDomain, registrableOf, sameOrg } from './domains';
import { LIMITS } from './types';
import { fragmentCarriesEmail } from '../aitmUrl';

/**
 * Where a link was found. 'attachment': inside an attachment, by the browser's content analysis (added to the link stage).
 * 'qr': decoded from a QR code in an image or PDF of the message, in the browser (src/lib/qr.ts, shared/phishing/qr.ts).
 */
export type LinkSource = 'text' | 'anchor' | 'image' | 'form' | 'area' | 'manual' | 'sender' | 'attachment' | 'reply_to' | 'mailto' | 'qr';

/**
 * Sources the parse stage adds from the message's addresses rather than from a link in it: the From domain ('sender'),
 * and the domain of a Reply-To or contact address that belongs to a different organisation ('reply_to', 'mailto').
 */
export const ADDRESS_SOURCES: ReadonlySet<LinkSource> = new Set<LinkSource>(['sender', 'reply_to', 'mailto']);
/** True for a source that is a real link in the message (or typed by the analyst), not a domain taken from an address. */
export const isMessageSource = (s: string): boolean => !ADDRESS_SOURCES.has(s as LinkSource);

export interface LinkWrapper { service: string; wrapperUrl: string; /** true when the original could only be recovered approximately */ approximate?: boolean }

export interface ExtractedLink {
  /** The URL as found in the message (after unwrapping a gateway rewrite). May contain credentials: display only. */
  url: string;
  /** Credential-free URL used for lookups and fetching. */
  normalized: string;
  host: string;
  registrableDomain: string | null;
  isIp: boolean;
  ipObfuscated: boolean;
  hasUserinfo: boolean;
  scheme: 'http' | 'https';
  /**
   * The link's `#fragment` carried an e-mail address (the AiTM / targeted-kit pre-fill). `normalized` never keeps the
   * fragment, so this flag (never the address) is what tells the link stage about it.
   */
  fragmentEmail?: boolean;
  /** First non-empty visible text of the anchor(s) pointing here. */
  text: string | null;
  /** The anchor text, when it itself looks like a URL / domain ("www.paypal.com"). */
  displayedUrl: string | null;
  displayedHost: string | null;
  /** True when the displayed domain belongs to a different organisation than the real destination. */
  displayMismatch: boolean;
  sources: LinkSource[];
  wrapper: LinkWrapper | null;
  count: number;
}

export interface SkippedLink { value: string; reason: string; source: LinkSource }

export interface LinkExtraction { links: ExtractedLink[]; skipped: SkippedLink[]; truncated: boolean }

/* ------------------------------------------------------------ unwrapping */

function unwrap(raw: string): { url: string; wrapper: LinkWrapper | null } {
  let u: URL;
  try { u = new URL(raw); } catch { return { url: raw, wrapper: null }; }
  const h = u.hostname.toLowerCase();
  const http = (v: string | null) => (v && /^https?:\/\//i.test(v) ? v : null);

  if (h === 'safelinks.protection.outlook.com' || h.endsWith('.safelinks.protection.outlook.com')) {
    const o = http(u.searchParams.get('url'));
    if (o) return { url: o, wrapper: { service: 'Microsoft Defender Safe Links', wrapperUrl: raw } };
  }
  if ((h === 'www.google.com' || h === 'google.com') && u.pathname === '/url') {
    const o = http(u.searchParams.get('q') ?? u.searchParams.get('url'));
    if (o) return { url: o, wrapper: { service: 'Google redirector', wrapperUrl: raw } };
  }
  if (h === 'urldefense.proofpoint.com' && u.pathname.startsWith('/v2/url')) {
    const p = u.searchParams.get('u');
    if (p) {
      try {
        const o = http(decodeURIComponent(p.replace(/-/g, '%').replace(/_/g, '/')));
        if (o) return { url: o, wrapper: { service: 'Proofpoint URL Defense v2', wrapperUrl: raw } };
      } catch { /* fall through */ }
    }
  }
  if (h === 'urldefense.com') {
    const m = u.pathname.match(/^\/v3\/__(.+?)__;/);
    const o = m ? http(m[1]) : null;
    if (o) return { url: o, wrapper: { service: 'Proofpoint URL Defense v3', wrapperUrl: raw, approximate: o.includes('*') } };
  }
  if (h === 'linkprotect.cudasvc.com' && u.pathname === '/url') {
    const o = http(u.searchParams.get('a'));
    if (o) return { url: o, wrapper: { service: 'Barracuda Link Protection', wrapperUrl: raw } };
  }
  return { url: raw, wrapper: null };
}

/* -------------------------------------------------------------- scanning */

const URL_RE = /\b(?:(?:https?|hxxps?|ftp):\/\/|www\.)[^\s<>"'`\u00a0]+/gi;

const MAX_URL_CHARS = 2048;
const MAX_TEXT_CANDIDATES = 2000;
const MAX_ANCHORS = 3000;
const MAX_TAGS = 60_000;
const MAX_HTML_SCANNED = 1_000_000;

/** Strips trailing sentence punctuation and unbalanced closing brackets: one pass, bounded length. */
function trimTrailing(u: string): string {
  let s = u.length > MAX_URL_CHARS ? u.slice(0, MAX_URL_CHARS) : u;
  const open: Record<string, number> = { '(': 0, '[': 0, '{': 0 };
  const close: Record<string, number> = { ')': 0, ']': 0, '}': 0 };
  for (const c of s) { if (c in open) open[c]++; else if (c in close) close[c]++; }
  const pair: Record<string, string> = { ')': '(', ']': '[', '}': '{' };
  for (;;) {
    const last = s[s.length - 1];
    if (!last) return s;
    if ('.,;:!?'.includes(last)) { s = s.slice(0, -1); continue; }
    if (pair[last] && close[last] > open[pair[last]]) { close[last]--; s = s.slice(0, -1); continue; }
    return s;
  }
}

const DISPLAY_RE = /^(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]\S*)?$/i;

export function extractLinks(input: { text?: string; html?: string | null; manual?: string[] }): LinkExtraction {
  const map = new Map<string, ExtractedLink>();
  const skipped: SkippedLink[] = [];
  let truncated = false;
  const MAX_SKIPPED = 200;

  const pushSkipped = (x: SkippedLink) => { if (skipped.length < MAX_SKIPPED) skipped.push(x); };
  const add = (rawIn: string, source: LinkSource, visibleText: string | null): string | null => {
    const cleaned = decodeEntities(rawIn).replace(/[\t\n\r]/g, '').trim();
    if (!cleaned || cleaned.startsWith('#')) return null;
    const scheme = cleaned.match(/^([a-z][a-z0-9+.-]*):/i)?.[1]?.toLowerCase();
    if (scheme && !['http', 'https', 'hxxp', 'hxxps'].includes(scheme) && !/^[a-z0-9.-]+:\d/i.test(cleaned)) {
      if (scheme !== 'cid') pushSkipped({ value: cleaned.slice(0, 200), reason: scheme === 'javascript' || scheme === 'data' ? `${scheme}: link` : `${scheme}: link (not a web URL)`, source });
      return null;
    }
    const candidate = cleaned.startsWith('//') ? `https:${cleaned}` : cleaned;
    if (!scheme && !candidate.startsWith('https:') && !/^(?:www\.|[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:[/:?#]|$))/i.test(candidate)) {
      pushSkipped({ value: cleaned.slice(0, 200), reason: 'relative link (no destination host)', source });
      return null;
    }
    const first = parseTargetUrl(candidate);
    if (!first.ok) { pushSkipped({ value: cleaned.slice(0, 200), reason: first.error, source }); return null; }
    const { url: target, wrapper } = unwrap(first.value.url);
    const parsed = wrapper ? parseTargetUrl(target) : first;
    if (!parsed.ok) { pushSkipped({ value: cleaned.slice(0, 200), reason: parsed.error, source }); return null; }
    const p = parsed.value;

    const key = p.lookupUrl;
    const existing = map.get(key);
    const text = visibleText && visibleText.trim() ? visibleText.trim().slice(0, 200) : null;
    const fragmentEmail = fragmentCarriesEmail(p.fragment);
    if (existing) {
      existing.count++;
      if (fragmentEmail) existing.fragmentEmail = true;
      if (!existing.sources.includes(source)) existing.sources.push(source);
      if (!existing.text && text) setText(existing, text);
      return key;
    }
    if (map.size >= LIMITS.links) { truncated = true; return null; }
    const link: ExtractedLink = {
      url: p.url,
      normalized: p.lookupUrl,
      host: p.host,
      registrableDomain: p.registrableDomain,
      isIp: p.isIp,
      ipObfuscated: p.ipObfuscated,
      hasUserinfo: p.hasUserinfo,
      scheme: p.scheme,
      text: null,
      displayedUrl: null,
      displayedHost: null,
      displayMismatch: false,
      sources: [source],
      wrapper,
      count: 1,
      ...(fragmentEmail ? { fragmentEmail: true } : {}),
    };
    if (text) setText(link, text);
    map.set(key, link);
    return key;
  };

  const setText = (link: ExtractedLink, text: string) => {
    link.text = text;
    const m = text.match(DISPLAY_RE);
    if (!m) return;
    link.displayedUrl = text;
    link.displayedHost = m[1].toLowerCase();
    const shown = registrableOf(link.displayedHost);
    link.displayMismatch = !!shown && !!link.registrableDomain && shown !== link.registrableDomain;
  };

  const rawHtml = input.html ?? '';
  const html = rawHtml.length > MAX_HTML_SCANNED ? rawHtml.slice(0, MAX_HTML_SCANNED) : rawHtml;
  if (rawHtml.length > MAX_HTML_SCANNED) truncated = true;
  // Text that merely repeats an anchor's visible label ("www.paypal.com") is what the link CLAIMS, not another destination.
  const shownInAnchors = new Set<string>();
  const norm = (v: string) => v.toLowerCase().replace(/^(?:https?|hxxps?):\/\//, '').replace(/\/+$/, '');
  if (html) {
    // closing </a> positions, found once; each opening anchor is paired with the first closing tag after it
    const closes: number[] = [];
    const closeRe = /<\/a\s{0,20}>/gi;
    for (let m = closeRe.exec(html); m && closes.length < 20_000; m = closeRe.exec(html)) closes.push(m.index);
    let ci = 0;
    const seenHref = new Set<string>();
    let heavy = 0;
    const hitCap = eachTag(html, ['a', 'area', 'form'], MAX_TAGS, (name, attrs, _start, end) => {
      const a = parseAttrs(attrs);
      if (name === 'area') { if (a.href) add(a.href, 'area', a.alt ?? null); return; }
      if (name === 'form') { if (a.action) add(a.action, 'form', null); return; }
      if (!a.href) return;
      // relative links, mailto: and javascript: have no destination to read a label for: record them cheaply
      if (!/^\s*(?:https?:|hxxps?:|\/\/|www\.)/i.test(a.href)) { add(a.href, 'anchor', null); return; }
      if (seenHref.has(a.href)) return;
      seenHref.add(a.href);
      if (++heavy > MAX_ANCHORS) { truncated = true; return; }
      while (ci < closes.length && closes[ci] < end) ci++;
      const close = ci < closes.length ? closes[ci] : -1;
      const inner = html.slice(end, close < 0 ? end + 500 : Math.min(close, end + 3000));
      const img = inner.match(/<img\b([^>]{0,1000})>/i);
      const label = htmlToText(inner).replace(/\s+/g, ' ') || (img ? parseAttrs(img[1]).alt ?? '' : '');
      if (label) shownInAnchors.add(norm(label));
      add(a.href, img && !htmlToText(inner) ? 'image' : 'anchor', label);
    });
    if (hitCap) truncated = true;
  }

  const text = input.text ?? '';
  if (text) {
    // an identical URL repeated thousands of times is parsed once; repeats only bump its counter
    const seenRaw = new Map<string, string | null>();
    let considered = 0;
    for (const m of text.matchAll(URL_RE)) {
      const u = trimTrailing(m[0]);
      if (seenRaw.has(u)) { const k = seenRaw.get(u); if (k) { const l = map.get(k); if (l) l.count++; } continue; }
      if (++considered > MAX_TEXT_CANDIDATES) { truncated = true; break; }
      seenRaw.set(u, shownInAnchors.has(norm(u)) ? null : add(u, 'text', null));
    }
  }
  // Defanged URLs in text ("hxxp://evil[.]com") are matched above; also catch "evil[.]com/path" written without a scheme only when manual.
  for (const raw of input.manual ?? []) {
    const v = refang(raw.trim());
    if (v) add(v, 'manual', null);
  }

  return { links: [...map.values()], skipped, truncated };
}

/**
 * The sender's own domain as a link, so it is investigated exactly like a URL found in the message body (same triage, same
 * OpenPhish check, same full lookup against every provider) and its findings flow into the verdict the same way.
 * The parse stage does not call it for consumer mailbox providers and large mail platforms (gmail.com, outlook.com,
 * yahoo.com ...): their website is the provider's, not the sender's, so a lookup or a rendered page says nothing about the
 * message and only produces noise. Returns null when the domain cannot be turned into a web URL.
 */
export function senderDomainLink(domain: string | null | undefined): ExtractedLink | null {
  const d = domain?.trim().toLowerCase().replace(/\.$/, '');
  if (!d) return null;
  const parsed = parseTargetUrl(`https://${d}/`);
  if (!parsed.ok) return null;
  const p = parsed.value;
  return {
    url: p.url, normalized: p.lookupUrl, host: p.host, registrableDomain: p.registrableDomain, isIp: p.isIp, ipObfuscated: p.ipObfuscated,
    hasUserinfo: p.hasUserinfo, scheme: p.scheme, text: null, displayedUrl: null, displayedHost: null, displayMismatch: false,
    sources: ['sender'], wrapper: null, count: 1,
  };
}

/** Other-organisation address domains investigated per message (each costs a full lookup and may be rendered). */
export const ADDRESS_LINK_MAX = 2;
const EMAIL_IN_TEXT = /(?:mailto:)?[a-z0-9._%+-]{1,64}@((?:[a-z0-9-]{1,63}\.)+[a-z]{2,24})\b/gi;

/** The domains of the e-mail addresses written in the message (bare or as mailto: links), in order of appearance. */
export function addressDomainsInText(text: string, cap = 50): string[] {
  const out: string[] = [];
  for (const m of text.slice(0, 200_000).matchAll(EMAIL_IN_TEXT)) {
    const d = m[1].toLowerCase();
    if (!out.includes(d)) out.push(d);
    if (out.length >= cap) break;
  }
  return out;
}

/**
 * The domains of the Reply-To and contact addresses that belong to a different organisation than the From domain, as links
 * investigated like the sender domain (full lookup, rendered page): "reply to sales@other-company.com" sends the
 * conversation to a domain the visible sender does not control, and that domain is often days old or has no website.
 * Left out: the From organisation itself, the recipients' own organisations (quoted threads, signatures), consumer
 * mailbox providers and large mail platforms (gmail.com says nothing; the Reply-To finding already covers a free-mail
 * Reply-To) and domains that
 * do not parse. Reply-To comes first, then the addresses in the body; at most ADDRESS_LINK_MAX.
 */
export function addressDomainLinks(input: { fromDomain: string | null; replyTo: (string | null | undefined)[]; inBody: string[]; recipients: (string | null | undefined)[] }): ExtractedLink[] {
  const out: ExtractedLink[] = [];
  const skip = (d: string) => !d || sameOrg(d, input.fromDomain) || input.recipients.some((r) => sameOrg(d, r)) || isPlatformDomain(d) || out.some((l) => sameOrg(l.host, d));
  const add = (domain: string | null | undefined, source: 'reply_to' | 'mailto') => {
    const d = domain?.trim().toLowerCase().replace(/\.$/, '') ?? '';
    if (out.length >= ADDRESS_LINK_MAX || skip(d)) return;
    const link = senderDomainLink(registrableOf(d) ?? d);
    if (link) out.push({ ...link, sources: [source] });
  };
  for (const d of input.replyTo) add(d, 'reply_to');
  for (const d of input.inBody) add(d, 'mailto');
  return out;
}

/** Adds the address-domain links after the sender domain, merging each into an identical link already in the list. */
export function withAddressLinks(links: ExtractedLink[], extra: ExtractedLink[]): ExtractedLink[] {
  const out = [...links];
  let at = out.findIndex((l) => l.sources.includes('sender')) + 1;
  for (const e of extra) {
    const same = out.find((l) => l.normalized === e.normalized);
    if (same) { for (const s of e.sources) if (!same.sources.includes(s)) same.sources.push(s); continue; }
    out.splice(at++, 0, e);
  }
  return out;
}

/** Puts the sender-domain link first, merging it into an identical body link instead of listing the same URL twice. */
export function withSenderLink(links: ExtractedLink[], sender: ExtractedLink | null): ExtractedLink[] {
  if (!sender) return links;
  const same = links.find((l) => l.normalized === sender.normalized);
  if (!same) return [sender, ...links];
  if (!same.sources.includes('sender')) same.sources.push('sender');
  return [same, ...links.filter((l) => l !== same)];
}
