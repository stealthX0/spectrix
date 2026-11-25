/**
 * PDF extraction (best effort, nothing rendered or executed): link and submit-form targets, JavaScript source,
 * embedded files, form field names and the text of FlateDecode content streams. The existing static check already
 * counts /JavaScript, /OpenAction, /Launch and friends; this adds the CONTENT those keywords point at.
 */
import { latin1 } from '../decode';
import type { Env } from '../env';
import { inflate } from '../inflate';

const MAX_PDF = 16 * 1024 * 1024;
const MAX_STREAMS = 600;
const MAX_STREAM_OUT = 4 * 1024 * 1024;
const MAX_STREAM_TOTAL = 32 * 1024 * 1024;

/** Undoes PDF literal-string escapes. */
function unescapePdf(s: string): string {
  return s.replace(/\\(?:([nrtbf()\\])|([0-7]{1,3})|\r?\n)/g, (_m, c: string | undefined, oct: string | undefined) => {
    if (oct) return String.fromCharCode(parseInt(oct, 8) & 255);
    if (!c) return '';
    return ({ n: '\n', r: '\r', t: '\t', b: '\b', f: '\f' } as Record<string, string>)[c] ?? c;
  });
}
const hexString = (h: string): string => {
  const clean = h.replace(/\s+/g, '');
  let out = '';
  for (let i = 0; i + 1 < clean.length && out.length < 20_000; i += 2) out += String.fromCharCode(parseInt(clean.substr(i, 2), 16));
  return out;
};
/** Reads a PDF literal string starting at s[i] === '(' (balanced parentheses, backslash escapes). */
function literalAt(s: string, i: number, max = 20_000): string | null {
  if (s[i] !== '(') return null;
  let depth = 0;
  for (let j = i; j < s.length && j - i < max; j++) {
    const c = s[j];
    if (c === '\\') { j++; continue; }
    if (c === '(') depth++;
    else if (c === ')' && --depth === 0) return unescapePdf(s.slice(i + 1, j));
  }
  return null;
}
const skipWs = (s: string, i: number) => { while (i < s.length && /\s/.test(s[i])) i++; return i; };

/** Text shown by a content stream: (string) Tj and [(string) n (string)] TJ. */
export function pdfStreamText(content: string): string {
  const parts: string[] = [];
  for (const m of content.matchAll(/\[((?:[^\]\\]|\\.){1,6000})\]\s*TJ|\(((?:\\.|[^\\)]){1,4000})\)\s*(?:Tj|'|")/g)) {
    if (m[1] !== undefined) {
      let line = '';
      for (const p of m[1].matchAll(/\(((?:\\.|[^\\)]){0,4000})\)|(-?\d+(?:\.\d+)?)/g)) {
        if (p[1] !== undefined) line += unescapePdf(p[1]);
        else if (Number(p[2]) < -200) line += ' ';
      }
      parts.push(line);
    } else parts.push(unescapePdf(m[2]));
    if (parts.length > 20_000) break;
  }
  return parts.join('\n').replace(/[^\S\n]+/g, ' ').trim();
}

export async function extractPdf(env: Env, entry: string, bytes: Uint8Array): Promise<void> {
  const raw = bytes.subarray(0, Math.min(bytes.length, MAX_PDF));
  const s = latin1(raw);

  /* streams: inflate what is Flate, keep text and object streams */
  const objText: string[] = [s];
  const objStreams = new Map<number, string>();
  const pageText: string[] = [];
  let total = 0;
  let embedded = 0;
  let n = 0;
  const re = /stream\r?\n/g;
  for (let m = re.exec(s); m && n < MAX_STREAMS; m = re.exec(s)) {
    if (env.budget.expired() || total > MAX_STREAM_TOTAL) { if (total > MAX_STREAM_TOTAL) env.budget.trip('pdf-streams', 'PDF stream data was cut at the size limit.'); break; }
    if (s.slice(Math.max(0, m.index - 3), m.index) === 'end') continue; // "endstream"
    const start = m.index + m[0].length;
    const end = s.indexOf('endstream', start);
    if (end < 0) break;
    n++;
    const objStart = Math.max(0, s.lastIndexOf('obj', m.index));
    const dict = s.slice(Math.max(objStart, m.index - 2500), m.index);
    const objNum = Number(/(\d{1,8})\s+\d{1,5}\s+$/.exec(s.slice(Math.max(0, objStart - 24), objStart))?.[1] ?? NaN);
    const declared = /\/Length\s+(\d{1,9})(?!\s+\d+\s+R)/.exec(dict);
    const exact = declared ? Number(declared[1]) : NaN;
    let data = raw.subarray(start, Number.isFinite(exact) && start + exact <= end ? start + exact : Math.min(end, start + MAX_STREAM_OUT * 2));
    if (/\/FlateDecode|\/Fl\b/.test(dict)) {
      let r = await inflate(data, 'deflate', MAX_STREAM_OUT);
      // without a usable /Length the data runs to "endstream", which includes the end-of-line before it
      if (!r.ok && data.length > 1 && (data[data.length - 1] === 10 || data[data.length - 1] === 13)) r = await inflate(data.subarray(0, data[data.length - 2] === 13 ? data.length - 2 : data.length - 1), 'deflate', MAX_STREAM_OUT);
      if (!r.ok) continue;
      data = r.bytes;
    } else if (/\/Filter\b/.test(dict)) continue; // other filters (LZW, ASCII85, DCT…): not decoded here
    total += data.length;
    if (/\/EmbeddedFile\b/.test(dict)) {
      if (embedded < 5) { embedded++; env.addFact({ id: 'pdf-embedded-file', entry, detail: `embedded file ${embedded}: ${data.length} bytes` }); await env.child(`pdf-embedded-${embedded}.bin`, data, 'file embedded in the PDF'); }
      continue;
    }
    const text = latin1(data);
    if (/\/ObjStm\b/.test(dict)) objText.push(text);
    if (Number.isFinite(objNum) && text.length < 200_000) objStreams.set(objNum, text);
    if (/\bT[jJ]\b/.test(text) && /\bBT\b/.test(text)) pageText.push(pdfStreamText(text));
  }
  const all = objText.join('\n');

  /* links, submit-form targets, JavaScript */
  let uris = 0;
  for (const m of all.matchAll(/\/URI\s*(?=[(<])/g)) {
    const i = m.index + m[0].length;
    let u: string | null = null;
    if (all[i] === '(') u = literalAt(all, i);
    else { const h = /^<([0-9A-Fa-f\s]{4,4000})>/.exec(all.slice(i, i + 4100)); if (h) u = hexString(h[1]); }
    if (u && /^https?:\/\//i.test(u)) { env.addUrl({ raw: u, kind: 'pdf-action', entry }); uris++; }
    if (uris >= 500) break;
  }
  if (uris) env.addFact({ id: 'pdf-uri', entry, detail: `${uris} link action(s)` });
  let submit = 0;
  for (const m of all.matchAll(/\/SubmitForm\b/g)) {
    submit++;
    const ctx = all.slice(m.index, m.index + 800);
    const fi = ctx.search(/\/F\s*\(/);
    const u = fi >= 0 ? literalAt(ctx, ctx.indexOf('(', fi)) : null;
    if (u && /^https?:/i.test(u)) env.addUrl({ raw: u, kind: 'form-action', entry });
    if (submit >= 20) break;
  }
  if (submit) env.addFact({ id: 'pdf-submitform', entry, detail: `${submit} submit-form action(s)` });
  if (/\/AcroForm\b/.test(all)) {
    const fields = [...all.matchAll(/\/T\s*\(([^)]{1,60})\)/g)].map((m) => m[1]).slice(0, 200);
    env.addFact({ id: 'pdf-acroform', entry, detail: `${fields.length} named field(s)`, data: { fields: fields.slice(0, 40) } });
  }
  const js: string[] = [];
  for (const m of all.matchAll(/\/JS\s*(?=[(<\d])/g)) {
    const i = m.index + m[0].length;
    if (all[i] === '(') { const t = literalAt(all, i); if (t) js.push(t); }
    else if (all[i] === '<') { const h = /^<([0-9A-Fa-f\s]{4,20000})>/.exec(all.slice(i, i + 20_100)); if (h) js.push(hexString(h[1])); }
    else { const r = /^(\d{1,8})\s+\d{1,5}\s+R/.exec(all.slice(i, i + 30)); if (r && objStreams.has(Number(r[1]))) js.push(objStreams.get(Number(r[1]))!); }
    if (js.length >= 50) break;
  }
  if (js.length) { env.addFact({ id: 'pdf-javascript', entry, detail: `${js.length} script(s)` }); env.addText(`${entry} › JavaScript`, 'script', js.join('\n/* — */\n')); }
  const li = all.search(/\/Launch\b/);
  if (li >= 0) {
    const seg = all.slice(li, li + 500);
    const fi = seg.search(/\/F\s*\(/);
    const cmd = fi >= 0 ? literalAt(seg, seg.indexOf('(', fi), 300) : null;
    if (cmd) env.addFact({ id: 'pdf-launch', entry, detail: cmd });
  }

  const text = pageText.join('\n').trim();
  if (text) env.addText(entry, 'text', text);
}
