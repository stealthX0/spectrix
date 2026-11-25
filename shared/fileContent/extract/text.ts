/**
 * Text-like formats: plain text, CSV, HTML / HTA / SVG and scripts. Forms and their targets, hidden frames, scripts,
 * meta refresh, data: URIs and SVG scripts become facts; script text and macro-like content go to the rules.
 * Nothing is rendered, evaluated or executed.
 */
import { decodeText } from '../decode';
import type { Env } from '../env';
import { LIMITS } from '../limits';
import { extOf } from '../names';
import { htmlToText } from '../../phishing/html';
import { eachTagSafe } from './tags';

const TAGS = ['form', 'input', 'textarea', 'select', 'iframe', 'frame', 'meta', 'a', 'img', 'link', 'script', 'base', 'foreignObject', 'embed', 'object'];
const IS_HTTP = /^https?:\/\//i;
const HIDDEN_STYLE = /display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?![.\d])|(?:left|top)\s*:\s*-\d{3,}/i;

export type FieldClass = 'password' | 'otp' | 'card' | 'phrase' | 'ssn' | 'identity';

export function fieldClasses(tag: string, a: Record<string, string>): FieldClass[] {
  const type = (a.type ?? '').toLowerCase();
  if (['hidden', 'submit', 'button', 'checkbox', 'radio', 'image', 'file', 'reset'].includes(type)) return [];
  const hay = `${a.name ?? ''} ${a.id ?? ''} ${a.placeholder ?? ''} ${a['aria-label'] ?? ''} ${a.autocomplete ?? ''}`.toLowerCase();
  const out: FieldClass[] = [];
  if (type === 'password' || /passw|pwd|passcode|\bpin\b/.test(hay)) out.push('password');
  if (/\botp\b|one[- ]?time|verification[- ]?code|\b2fa\b|\bmfa\b|sms[- ]?code|authenticator|one-time-code/.test(hay)) out.push('otp');
  if (/card[- ]?n(?:um|o)|cc-?num|cc-number|\bcvv\b|\bcvc\b|card[- ]?holder|cc-exp|cc-csc/.test(hay)) out.push('card');
  if (/seed|recovery[- ]?phrase|mnemonic|secret[- ]?phrase|private[- ]?key/.test(hay) || (tag === 'textarea' && /wallet/.test(hay))) out.push('phrase');
  if (/\bssn\b|social[- ]?security/.test(hay)) out.push('ssn');
  if (type === 'email' || /e-?mail|user-?name|\blogin\b|\bacct\b|account/.test(hay)) out.push('identity');
  return out;
}

const hostOf = (u: string): string => { try { return new URL(u).hostname.toLowerCase(); } catch { return ''; } };

function scanHtml(env: Env, entry: string, html: string, kind: 'html' | 'svg'): void {
  env.addText(entry, 'html-source', html);
  const readable = htmlToText(html.slice(0, 1_000_000));
  env.addText(entry, 'text', readable);

  interface FormInfo { start: number; close: number; attrs: Record<string, string>; classes: Set<FieldClass> }
  const forms: FormInfo[] = [];
  const looseClasses = new Set<FieldClass>();
  const ownHosts = new Set<string>();
  let images = 0, links = 0, scripts = 0, qrHints = 0;

  eachTagSafe(html, TAGS, 40_000, (tag, a, start, end) => {
    const t = tag.toLowerCase();
    if (t === 'form') forms.push({ start, close: (() => { const c = html.indexOf('</form', end); return c < 0 ? html.length : c; })(), attrs: a, classes: new Set() });
    else if (t === 'input' || t === 'textarea' || t === 'select') {
      const cls = fieldClasses(t, a);
      let f: FormInfo | undefined;
      for (let i = forms.length - 1; i >= 0; i--) if (start > forms[i].start && start < forms[i].close) { f = forms[i]; break; }
      for (const c of cls) (f ? f.classes : looseClasses).add(c);
    } else if (t === 'iframe' || t === 'frame') {
      const src = a.src ?? '';
      if (IS_HTTP.test(src)) env.addUrl({ raw: src, kind: 'attribute', entry });
      const w = Number(a.width), h = Number(a.height);
      if ((a.width !== undefined && w <= 1) || (a.height !== undefined && h <= 1) || HIDDEN_STYLE.test(a.style ?? '') || 'hidden' in a) env.addFact({ id: 'html-hidden-iframe', entry, detail: src.slice(0, 300), data: { src: src.slice(0, 600) } });
    } else if (t === 'meta') {
      if ((a['http-equiv'] ?? '').toLowerCase() === 'refresh') {
        const m = /^\s*\d+\s*;\s*url\s*=\s*['"]?([^'"]+)/i.exec(a.content ?? '');
        if (m) { env.addFact({ id: 'html-meta-refresh', entry, detail: m[1].slice(0, 300), data: { target: m[1].slice(0, 600) } }); if (IS_HTTP.test(m[1])) env.addUrl({ raw: m[1], kind: 'attribute', entry }); }
      }
      if ((a.property ?? '').toLowerCase() === 'og:url' && IS_HTTP.test(a.content ?? '')) ownHosts.add(hostOf(a.content));
    } else if (t === 'link') {
      if (/canonical/i.test(a.rel ?? '') && IS_HTTP.test(a.href ?? '')) ownHosts.add(hostOf(a.href));
      else if (IS_HTTP.test(a.href ?? '')) env.addUrl({ raw: a.href, kind: 'attribute', entry });
    } else if (t === 'base') { if (IS_HTTP.test(a.href ?? '')) ownHosts.add(hostOf(a.href)); }
    else if (t === 'a') {
      const href = a.href ?? a['xlink:href'] ?? '';
      if (IS_HTTP.test(href) && links++ < 2000) { env.addUrl({ raw: href, kind: 'hyperlink', entry }); if (kind === 'svg') env.addFact({ id: 'svg-link', entry, detail: href.slice(0, 300) }); }
    } else if (t === 'img') {
      images++;
      if (IS_HTTP.test(a.src ?? '')) env.addUrl({ raw: a.src, kind: 'attribute', entry });
      if (/qr/i.test(`${a.alt ?? ''} ${a.src ?? ''}`.slice(0, 300))) qrHints++;
    } else if (t === 'script') {
      scripts++;
      if (IS_HTTP.test(a.src ?? '')) env.addUrl({ raw: a.src, kind: 'attribute', entry });
      if (kind === 'svg') env.addFact({ id: 'svg-script', entry, detail: (a.src ?? 'inline script').slice(0, 200) });
      const close = html.indexOf('</script', end);
      const body = html.slice(end, close < 0 ? Math.min(html.length, end + 300_000) : Math.min(close, end + 300_000));
      if (body.trim()) { if (scripts <= LIMITS.maxScripts) env.addText(entry, 'script', body); else env.budget.trip('scripts', `More than ${LIMITS.maxScripts} scripts in one page; the rest were not read.`); }
    } else if (t === 'foreignobject') env.addFact({ id: 'svg-foreignobject', entry });
    else if ((t === 'embed' || t === 'object') && IS_HTTP.test(a.src ?? a.data ?? '')) env.addUrl({ raw: a.src ?? a.data, kind: 'attribute', entry });
  });

  if (forms.length > LIMITS.maxForms) env.budget.trip('forms', `More than ${LIMITS.maxForms} forms in one page; the rest were not read.`);
  for (const f of forms.slice(0, LIMITS.maxForms)) {
    const given = (f.attrs.action ?? '').trim();
    // a protocol-relative action (//host/path) goes to another host over the page's own scheme: read it as https
    const action = /^\/\/[^/\\]/.test(given) ? `https:${given}` : given;
    const absolute = IS_HTTP.test(action);
    const host = absolute ? hostOf(action) : '';
    if (absolute) env.addUrl({ raw: action, kind: 'form-action', entry });
    env.addFact({ id: 'html-form', entry, detail: `${absolute ? action.slice(0, 200) : action ? 'relative action' : 'no action'}`, data: { action: action.slice(0, 600), absolute, host, sameHost: !!host && ownHosts.has(host), method: (f.attrs.method ?? 'get').toLowerCase(), classes: [...f.classes] } });
  }
  if (looseClasses.size) env.addFact({ id: 'html-loose-fields', entry, data: { classes: [...looseClasses] } });

  if (kind === 'svg') {
    const head = html.slice(0, 2_000_000);
    if (/\son(?:load|click|mouseover|focus|error|begin|end|repeat|activate)\s*=/i.test(head)) env.addFact({ id: 'svg-handler', entry, detail: 'event handler attribute' });
    // javascript: in any attribute value, and animation elements that rewrite a link target at run time
    const js = /=\s{0,20}["']?\s{0,20}(?:javascript|vbscript)\s{0,5}:/i.exec(head);
    if (js) env.addFact({ id: 'svg-handler', entry, detail: 'javascript: attribute value' });
    if (/<(?:set|animate)\b[^>]{0,600}attributeName\s*=\s*["']?(?:xlink:)?href/i.test(head)) env.addFact({ id: 'svg-handler', entry, detail: '<set>/<animate> rewrites a link target' });
  }
  // data: URIs (HTML smuggling carries whole files this way)
  let du = 0;
  for (const m of html.slice(0, 4_000_000).matchAll(/data:([\w/+.-]{3,60})(;base64)?,/gi)) {
    if (du++ >= LIMITS.maxDataUris) { env.budget.trip('data-uris', `More than ${LIMITS.maxDataUris} data: URIs in one page; the rest were not read.`); break; }
    let e = m.index + m[0].length;
    const limit = Math.min(html.length, e + 5_000_000);
    while (e < limit && !'"\'<> )\n\r'.includes(html[e])) e++;
    env.addFact({ id: 'html-data-uri', entry, detail: `${m[1]}${m[2] ?? ''}, ~${e - m.index - m[0].length} chars`, data: { mime: m[1].toLowerCase(), base64: !!m[2], chars: e - m.index - m[0].length } });
  }
  env.addFact({ id: 'html-summary', entry, data: { images, links, scripts, forms: forms.length, textChars: readable.length, qrHints } });
}

const CSV_INJECTION = /(?:^|[,;\t"])[ \t]*[=+\-@][ \t]*(?:cmd\b|powershell|mshta|msexcel\||rundll32|regsvr32|wscript|cscript|dde\b|hyperlink\s*\(|importxml|importdata|webservice|call\s*\()/gim;

export async function extractText(env: Env, entry: string, bytes: Uint8Array, kind: 'text' | 'csv' | 'script' | 'html' | 'svg', name: string): Promise<void> {
  const { text, encoding, cut } = decodeText(bytes);
  if (cut) env.budget.trip('text-entry', `Text from ${name} was cut at ${Math.round(LIMITS.maxTextPerEntry / 1000)} thousand characters.`);
  if (encoding !== 'utf-8') env.addFact({ id: 'text-encoding', entry, detail: encoding });
  const ext = extOf(name);
  if (kind === 'html' || kind === 'svg') { scanHtml(env, entry, text, kind); return; }
  if (kind === 'script') {
    env.addText(entry, 'script', text);
    if (text.startsWith('#@~^')) env.addFact({ id: 'encoded-script', entry, detail: 'Microsoft Script Encoder (VBE/JSE)' });
    if ((ext === 'hta' || ext === 'wsf' || ext === 'wsh') && /<script\b|<job\b|<html/i.test(text.slice(0, 4000))) scanHtml(env, entry, text, 'html');
    return;
  }
  env.addText(entry, 'text', text);
  if (kind === 'csv') {
    const hits: string[] = [];
    for (const m of text.slice(0, 2_000_000).matchAll(CSV_INJECTION)) { hits.push(m[0].trim().slice(0, 100)); if (hits.length >= 5) break; }
    if (hits.length) env.addFact({ id: 'csv-formula', entry, detail: hits.join(' | ') });
  }
}
