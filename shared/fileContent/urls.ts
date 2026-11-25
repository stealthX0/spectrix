/**
 * URL extraction from content: plain, defanged (hxxp, [.], (dot)), URL-encoded and base64 / char-code encoded (bounded
 * decoding, depth 2), then normalisation with the app's URL parser, de-duplication, caps and ranking for enrichment.
 * Nothing here requests a URL.
 */
import { refang } from '../domain';
import { parseMsOAuthUrl } from '../oauthMs';
import { SUSPICIOUS_TLDS, analyzeUrlHeuristics, parseTargetUrl } from '../url';
import { decodeText } from './decode';
import { LIMITS } from './limits';
import type { Decoded, TextKind, UrlHit, UrlKind, UrlRecord, UrlSource } from './types';

// eslint-disable-next-line no-control-regex
const URL_TAIL = '[^\\s"\'<>\\\\^`{}|\\]\\u0000-\\u001f\\u00a0\\u2028\\u2029]';
/** http(s) URLs; an IPv6 literal host ([2001:db8::1]) is allowed, any other "]" ends the URL. */
const URL_RE = new RegExp(`https?:\\/\\/(?:\\[[0-9A-Fa-f:.]{2,45}\\]${URL_TAIL}{0,2048}|${URL_TAIL}{4,2048})`, 'gi');
/** Hex-encoded http(s) URLs, plain (68747470…) or with \\x escapes (\\x68\\x74…). */
const HEX_URL_RE = /(?:\\x)?68(?:\\x)?74(?:\\x)?74(?:\\x)?70(?:(?:\\x)?[0-9A-Fa-f]{2}){6,2000}/gi;
/** Chains of string literals joined with & or + ("ht" & "tp://" & "x", 'ht' + 'tp://'). */
const LITERAL_CHAIN_RE = /(?:"[^"\n]{0,200}"|'[^'\n]{0,200}')(?:\s{0,20}[&+]\s{0,20}(?:"[^"\n]{0,200}"|'[^'\n]{0,200}')){1,400}/g;
const ENCODED_RE = /https?%(?:25)?3A%(?:25)?2F%(?:25)?2F[A-Za-z0-9%._~!$&'()*+,;=:@/?#-]{4,2048}/gi;
const BASE64_RE = /[A-Za-z0-9+/]{24,20000}={0,2}/g;
const CHR_RE = /(?:Chr[W$]?\(\s*\d{2,3}\s*\)\s*[&+]\s*){7,}Chr[W$]?\(\s*\d{2,3}\s*\)/gi;
const FROMCHARCODE_RE = /fromCharCode\(\s*((?:\d{2,3}\s*,\s*){7,}\d{2,3})\s*\)/gi;
const MAX_SCAN = 2_000_000;

/** Namespace identifiers that appear in every Office / SVG / PDF file. They are names, not links to visit. */
const NAMESPACE_HOSTS = new Set(['schemas.openxmlformats.org', 'schemas.microsoft.com', 'purl.org', 'www.w3.org', 'ns.adobe.com', 'www.openoffice.org', 'openoffice.org', 'docs.oasis-open.org', 'www.xml.org', 'schemas.xmlsoap.org', 'www.microsoft.com']);

/** Drops trailing punctuation; a closing parenthesis or bracket stays when the URL opened one (…/Foo_(bar)). */
export function trimTail(u: string): string {
  let e = u.length;
  const count = (c: string) => { let n = 0; for (let i = 0; i < e; i++) if (u[i] === c) n++; return n; };
  while (e > 0) {
    const c = u[e - 1];
    if ('.,;:!?\'"'.includes(c)) { e--; continue; }
    if (c === ')' && count('(') < count(')')) { e--; continue; }
    if (c === ']' && count('[') < count(']')) { e--; continue; }
    break;
  }
  return u.slice(0, e);
}
const tryDecode = (s: string): string | null => { try { return decodeURIComponent(s); } catch { return null; } };

function b64decode(token: string): Uint8Array | null {
  try {
    const t = token.length % 4 === 0 ? token : token + '='.repeat(4 - (token.length % 4));
    const bin = atob(t);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch { return null; }
}

/** Strings that rebuild text from character codes (VBA Chr() chains, JavaScript fromCharCode), decoded. */
export function decodeCharCodes(text: string, cap = 50): string[] {
  const out: string[] = [];
  for (const m of text.slice(0, MAX_SCAN).matchAll(CHR_RE)) {
    out.push([...m[0].matchAll(/\((\s*\d{2,3}\s*)\)/g)].map((x) => String.fromCharCode(Number(x[1]))).join(''));
    if (out.length >= cap) return out;
  }
  for (const m of text.slice(0, MAX_SCAN).matchAll(FROMCHARCODE_RE)) {
    out.push(m[1].split(',').map((x) => String.fromCharCode(Number(x.trim()))).join(''));
    if (out.length >= cap) break;
  }
  return out;
}

/** Hex-encoded URLs (plain hex or \\x escapes), decoded. Bounded by count. */
export function decodeHexUrls(text: string, cap = 50): string[] {
  const out: string[] = [];
  for (const m of text.slice(0, MAX_SCAN).matchAll(HEX_URL_RE)) {
    const hex = m[0].replace(/\\x/gi, '');
    let s = '';
    for (let i = 0; i + 1 < hex.length; i += 2) s += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16));
    out.push(s);
    if (out.length >= cap) break;
  }
  return out;
}

/**
 * Source with chains of string literals joined into one literal ("WScr" & "ipt.Sh" & "ell" → "WScript.Shell"), so
 * rules and URL extraction see what the code builds at run time. Linear; text outside the chains is unchanged.
 */
export function joinStringLiterals(text: string): string {
  const body = text.length > MAX_SCAN ? text.slice(0, MAX_SCAN) : text;
  if (!/["'][ \t]{0,20}[&+]/.test(body)) return body;
  return body.replace(LITERAL_CHAIN_RE, (chain) => {
    const parts = [...chain.matchAll(/"([^"\n]{0,200})"|'([^'\n]{0,200})'/g)].map((m) => m[1] ?? m[2] ?? '');
    return `"${parts.join('')}"`;
  });
}

/** Decodes base64 tokens in code-like text; keeps only what looks like text. Bounded by count and total size. */
export function decodeBase64Tokens(text: string, maxTokens = 200, maxBytes = 2_000_000): string[] {
  const out: string[] = [];
  let bytes = 0;
  for (const m of text.slice(0, MAX_SCAN).matchAll(BASE64_RE)) {
    if (out.length >= maxTokens || bytes > maxBytes) break;
    const raw = b64decode(m[0]);
    if (!raw || raw.length < 12) continue;
    bytes += raw.length;
    const s = decodeText(raw, 200_000).text;
    // keep results that are mostly printable (decoded URLs, PowerShell, scripts), not compressed or binary blobs
    let printable = 0;
    for (let i = 0; i < Math.min(s.length, 400); i++) { const c = s.charCodeAt(i); if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) printable++; }
    if (printable / Math.max(1, Math.min(s.length, 400)) > 0.9) out.push(s);
  }
  return out;
}

const CODE_KINDS: ReadonlySet<TextKind> = new Set(['macro', 'script', 'formula', 'field', 'html-source']);

/** Finds URL candidates in a block of text and hands each to `push`. `kind` is the source kind recorded with every hit. */
export function urlsFromText(text: string, kind: UrlKind, entry: string, push: (h: UrlHit) => void, textKind: TextKind = 'text', depth = 0): void {
  const body = text.length > MAX_SCAN ? text.slice(0, MAX_SCAN) : text;
  const add = (raw: string, decoded?: Decoded) => push({ raw: trimTail(raw), kind, entry, ...(decoded ? { decoded } : {}) });

  for (const m of body.matchAll(URL_RE)) {
    let u = m[0];
    // a URL wrapped at a line break: rejoin when the next line starts with a path or query fragment and nothing else
    const after = m.index + u.length;
    if (body[after] === '\n' || (body[after] === '\r' && body[after + 1] === '\n')) {
      const rest = /^[A-Za-z0-9%._~\-/?=&#+]{1,400}(?=\s|$)/.exec(body.slice(after + (body[after] === '\r' ? 2 : 1), after + 402));
      if (rest && !/^https?:/i.test(rest[0]) && (/[/?=&%-]$/.test(u) || /^[/?&=#]/.test(rest[0]))) u += rest[0];
    }
    add(u);
  }

  if (/hxxp|\[\s*[.:]\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}/i.test(body)) {
    for (const m of refang(body).matchAll(URL_RE)) if (!body.includes(trimTail(m[0]))) add(m[0], 'defanged');
  }
  if (/https?%(?:25)?3A/i.test(body)) {
    for (const m of body.matchAll(ENCODED_RE)) {
      let d = tryDecode(m[0]);
      if (d && /https?%(?:25)?3A/i.test(d)) d = tryDecode(d) ?? d;
      if (d) add(d, 'url-encoded');
    }
  }
  if (depth < 2 && (CODE_KINDS.has(textKind) || depth > 0)) {
    const chars = decodeCharCodes(body);
    const decoded: [string, Decoded][] = [...chars.map((s): [string, Decoded] => [s, 'char-codes']), ...decodeBase64Tokens(body).map((s): [string, Decoded] => [s, 'base64']), ...decodeHexUrls(body).map((s): [string, Decoded] => [s, 'hex'])];
    if (textKind !== 'html-source') {
      // URLs assembled from string pieces at run time: only those that the plain text does not already show
      const joined = joinStringLiterals(body);
      if (joined !== body) for (const m of joined.matchAll(URL_RE)) { const u = trimTail(m[0]); if (!body.includes(u)) add(u, 'joined'); }
    }
    for (const [s, how] of decoded) {
      if (/https?:|hxxp|%3A%2F|[A-Za-z0-9+/]{24,}/i.test(s)) {
        const before: UrlHit[] = [];
        urlsFromText(s, kind, entry, (h) => before.push(h), textKind, depth + 1);
        for (const h of before) push({ ...h, decoded: h.decoded ?? how });
      }
    }
  }
}

/* ------------------------------------------------------------ ranking */

/** Decodings that conceal an address (a defanged URL is written for humans, not hidden). */
export const isHidden = (d: Decoded | undefined): boolean => d === 'base64' || d === 'char-codes' || d === 'url-encoded' || d === 'hex' || d === 'joined';

const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at', 'tiny.cc', 'rb.gy', 'lnkd.in', 's.id', 't.ly', 'bl.ink', 'v.gd', 'clck.ru', 'qrco.de', 'adf.ly', 'shorte.st', 'urlz.fr']);
const RISKY_FILE = /\.(?:exe|msi|dll|scr|bat|cmd|ps1|vbs|vbe|js|jse|hta|wsf|lnk|iso|img|zip|rar|7z|jar|docm|xlsm|pptm|cab|apk|dmg|pkg)(?:$|[?#])/i;
const KIND_BASE: Record<UrlKind, number> = { template: 100, macro: 90, script: 85, 'form-action': 70, 'pdf-action': 60, relationship: 55, attribute: 45, hyperlink: 40, text: 30 };
const SEV_ADD: Record<string, number> = { critical: 25, high: 20, medium: 12, low: 4, info: 0 };

/** Ranks a record in place: where it came from first, then traits that make a link worth a look or a capture. */
export function rankRecord(r: UrlRecord): UrlRecord {
  const reasons: string[] = [];
  const parsed = parseTargetUrl(r.url);
  let score = Math.max(...r.sources.map((s) => KIND_BASE[s.kind]));
  const top = r.sources.reduce((a, s) => (KIND_BASE[s.kind] > KIND_BASE[a.kind] ? s : a), r.sources[0]);
  reasons.push(top.kind === 'template' ? 'remote template' : top.kind === 'macro' ? 'in macro code' : top.kind === 'script' ? 'in a script' : top.kind === 'form-action' ? 'form destination' : top.kind === 'pdf-action' ? 'PDF action' : top.kind === 'relationship' ? 'external relationship' : top.kind === 'hyperlink' ? 'hyperlink' : top.kind === 'attribute' ? 'markup attribute' : 'in text');
  if (parsed.ok) {
    const p = parsed.value;
    if (SHORTENERS.has(p.host) || (p.registrableDomain && SHORTENERS.has(p.registrableDomain))) { score += 15; reasons.push('link shortener'); }
    if (p.isIp) { score += 15; reasons.push('IP address host'); }
    if (p.tld && SUSPICIOUS_TLDS.has(p.tld)) { score += 10; reasons.push('unusual TLD'); }
    if (RISKY_FILE.test(p.path + (p.query ? `?${p.query}` : ''))) { score += 15; reasons.push('executable or archive file'); }
    if (parseMsOAuthUrl(p.lookupUrl)) { score += 25; reasons.push('Microsoft sign-in / OAuth'); }
    const worst = analyzeUrlHeuristics(p).reduce((m, s) => Math.max(m, SEV_ADD[s.severity] ?? 0), 0);
    if (worst >= 12) { score += worst; reasons.push('look-alike or heuristic match'); }
  }
  const places = new Set(r.sources.map((s) => `${s.entry}|${s.kind}`)).size;
  if (places > 1) { score += Math.min(16, 8 * (places - 1)); reasons.push(`appears in ${places} places`); }
  if (r.sources.some((s) => isHidden(s.decoded))) { score += 10; reasons.push('hidden by encoding'); }
  return { ...r, rank: score, reasons };
}

export interface UrlCollection { records: UrlRecord[]; total: number; cut: number; rejected: number; ignored: number }

/** Tracking parameters: two URLs that differ only in these are one link for counting and lookups. */
const TRACKING_PARAM = /^(?:utm_[a-z]+|fbclid|gclid|dclid|msclkid|mc_eid|mc_cid|_hsenc|_hsmi|yclid|igshid)$/i;
/** The key a URL is de-duplicated under: the normalised URL without tracking parameters. */
export function urlKey(lookupUrl: string): string {
  const q = lookupUrl.indexOf('?');
  if (q < 0) return lookupUrl;
  const hash = lookupUrl.indexOf('#', q);
  const query = lookupUrl.slice(q + 1, hash < 0 ? undefined : hash);
  const kept = query.split('&').filter((p) => p && !TRACKING_PARAM.test(p.split('=')[0]));
  return `${lookupUrl.slice(0, q)}${kept.length ? `?${kept.join('&')}` : ''}${hash < 0 ? '' : lookupUrl.slice(hash)}`;
}
/** Query parameters whose values identify a person or a session. */
const SECRET_PARAM = /^(?:token|access_?token|id_?token|refresh_?token|auth|authorization|code|key|api_?key|apikey|secret|sig|signature|session|sessionid|sid|jwt|otp|pass|password|pwd|email|e-mail|mail|user|username|login|uid|userid|recipient|rcpt|to|ticket|hash|nonce|state|t|k|s|e|u)$/i;
const EMAILISH = /^[^@\s]{1,64}(?:@|%40)[^@\s]{1,255}\.[a-z]{2,}$/i;
/** A value that looks like a token: long, mixed letters and digits, or base64 / hex shaped. */
const tokenish = (v: string): boolean => v.length >= 16 && /[a-z]/i.test(v) && /\d/.test(v) && /^[A-Za-z0-9._~%+/=-]+$/.test(v);

/**
 * The URL with query values that look like tokens or e-mail addresses replaced by REDACTED, for exports and saved
 * graphs: recipient-specific links identify the target and can be replayed. The host and path are kept.
 */
export function redactUrl(url: string): string {
  const q = url.indexOf('?');
  if (q < 0) return url;
  const hash = url.indexOf('#', q);
  const query = url.slice(q + 1, hash < 0 ? undefined : hash);
  const parts = query.split('&').map((p) => {
    const eq = p.indexOf('=');
    if (eq < 0) return tokenish(p) || EMAILISH.test(p) ? 'REDACTED' : p;
    const name = p.slice(0, eq), value = p.slice(eq + 1);
    if (!value) return p;
    let dec = value;
    try { dec = decodeURIComponent(value); } catch { /* keep the raw value */ }
    return SECRET_PARAM.test(name) || EMAILISH.test(dec) || tokenish(value) ? `${name}=REDACTED` : p;
  });
  return `${url.slice(0, q)}?${parts.join('&')}${hash < 0 ? '' : url.slice(hash)}`;
}

/**
 * True for a link that is probably made for one recipient: a token or e-mail address in its query, or a long token or
 * an e-mail address as a path segment. Visiting such a link tells the sender it was opened and can use up a one-time
 * link, so it is never captured automatically.
 */
export function looksRecipientSpecific(url: string): boolean {
  if (redactUrl(url) !== url) return true;
  const m = /^[a-z]+:\/\/[^/?#]*(\/[^?#]*)?/i.exec(url);
  const segs = (m?.[1] ?? '').split('/').filter(Boolean);
  return segs.some((seg) => { let d = seg; try { d = decodeURIComponent(seg); } catch { /* raw */ } return EMAILISH.test(d) || (seg.length >= 24 && tokenish(seg)); });
}

/** Kinds of source where a namespace identifier can appear as plain text; in code, links and forms it is a real address. */
const NAMESPACE_KINDS: ReadonlySet<UrlKind> = new Set(['text', 'attribute', 'relationship', 'pdf-action']);

/** Normalises, de-duplicates, ranks and caps the hits. `total` is the true number of unique URLs (up to a hard count cap). */
export function collectUrls(hits: UrlHit[]): UrlCollection {
  const map = new Map<string, UrlRecord>();
  const counted = new Set<string>();
  let rejected = 0;
  const ignored = new Set<string>();
  for (const h of hits) {
    if (!/^https?:\/\//i.test(h.raw)) { rejected++; continue; }
    const parsed = parseTargetUrl(h.raw);
    if (!parsed.ok) { rejected++; continue; }
    const p = parsed.value;
    // namespace identifiers (no query string) in plain text are names, not links; they are counted, not listed
    if (NAMESPACE_HOSTS.has(p.host) && NAMESPACE_KINDS.has(h.kind) && !p.query) { if (ignored.size < LIMITS.maxUrlCount) ignored.add(p.lookupUrl); continue; }
    const key = urlKey(p.lookupUrl);
    if (counted.size < LIMITS.maxUrlCount) counted.add(key);
    let rec = map.get(key);
    if (!rec) {
      if (map.size >= LIMITS.maxUrls) continue; // counted above, but not kept: the cut is reported
      rec = { url: p.lookupUrl, host: p.host, sources: [], hits: 0, rank: 0, reasons: [], hasUserinfo: p.hasUserinfo };
      map.set(key, rec);
    }
    rec.hits++;
    if (rec.sources.length < 8 && !rec.sources.some((s) => s.entry === h.entry && s.kind === h.kind && s.decoded === h.decoded)) {
      rec.sources.push({ entry: h.entry, kind: h.kind, ...(h.decoded ? { decoded: h.decoded } : {}) } as UrlSource);
    }
  }
  const order = new Map([...map.values()].map((r, i) => [r.url, i]));
  const records = [...map.values()].map(rankRecord).sort((a, b) => b.rank - a.rank || order.get(a.url)! - order.get(b.url)!);
  return { records, total: counted.size, cut: Math.max(0, counted.size - records.length), rejected, ignored: ignored.size };
}
