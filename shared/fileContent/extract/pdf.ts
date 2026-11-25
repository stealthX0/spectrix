/**
 * PDF extraction (best effort, nothing rendered or executed): link and submit-form targets, JavaScript source,
 * /Launch targets, embedded files, form field names and the text of FlateDecode content streams, including what sits
 * inside compressed object streams, where the static keyword check cannot see. Names written with #xx escapes
 * (/J#61vaScript) are decoded first. Streams that could not be read (encryption, failed inflate, other filters) are
 * reported as not opened, never skipped silently.
 */
import { latin1 } from '../decode';
import type { Env } from '../env';
import { inflate } from '../inflate';
import { LIMITS } from '../limits';

const MAX_STREAM_OUT = LIMITS.maxPdfStreamOut;
/** Filters that only carry images: not decoding them hides no script or link. */
const IMAGE_FILTER = /\/(?:DCTDecode|DCT|JPXDecode|JBIG2Decode|CCITTFaxDecode|CCF)\b/;
const NAME_DELIM = new Set([...' \t\r\n\f\0/[]()<>{}%'].map((c) => c.charCodeAt(0)));

/** Decodes #xx escapes inside PDF names (/J#61vaScript → /JavaScript). Linear; text outside names is unchanged. */
export function decodePdfNames(s: string): string {
  if (!s.includes('#')) return s;
  let out = '';
  let last = 0;
  for (let i = s.indexOf('/'); i >= 0 && i < s.length; i = s.indexOf('/', i + 1)) {
    let j = i + 1;
    let hash = false;
    while (j < s.length && !NAME_DELIM.has(s.charCodeAt(j))) { if (s.charCodeAt(j) === 35) hash = true; j++; }
    if (hash) {
      out += s.slice(last, i + 1) + s.slice(i + 1, j).replace(/#([0-9A-Fa-f]{2})/g, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
      last = j;
    }
    i = j - 1;
  }
  return out + s.slice(last);
}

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
  const { budget } = env;
  let raw = bytes;
  if (bytes.length > LIMITS.maxPdfBytes) {
    // the head and the tail: an incremental update or a script appended after padding sits at the end
    const head = LIMITS.maxPdfBytes - LIMITS.pdfTailBytes;
    raw = new Uint8Array(LIMITS.maxPdfBytes + 1);
    raw.set(bytes.subarray(0, head), 0);
    raw[head] = 10;
    raw.set(bytes.subarray(bytes.length - LIMITS.pdfTailBytes), head + 1);
    budget.trip('pdf-size', `The PDF is larger than ${Math.round(LIMITS.maxPdfBytes / 1048576)} MB; only its first ${Math.round(head / 1048576)} MB and last ${Math.round(LIMITS.pdfTailBytes / 1048576)} MB were read.`);
    env.notOpened(entry, `${Math.round((bytes.length - LIMITS.maxPdfBytes) / 1048576)} MB in the middle of the PDF were not read (size limit)`);
  }
  const s = latin1(raw);
  if (/\/Encrypt\b/.test(s)) {
    env.addFact({ id: 'pdf-encrypted', entry });
    env.notOpened(entry, 'encrypted PDF: its streams cannot be read here, so scripts, links and text inside them are unknown');
  }

  /* streams: inflate what is Flate, keep text and object streams */
  const objText: string[] = [s];
  const objStreams = new Map<number, string>();
  const pageText: string[] = [];
  let total = 0;
  let embedded = 0;
  let n = 0;
  let failed = 0;
  let otherFilter = 0;
  const re = /stream\r?\n/g;
  for (let m = re.exec(s); m; m = re.exec(s)) {
    if (budget.expired()) { env.notOpened(entry, 'time budget spent before every stream was read'); break; }
    if (total > LIMITS.maxPdfStreamTotal) { budget.trip('pdf-streams', 'PDF stream data was cut at the size limit.'); break; }
    if (s.slice(Math.max(0, m.index - 3), m.index) === 'end') continue; // "endstream"
    const start = m.index + m[0].length;
    const end = s.indexOf('endstream', start);
    if (end < 0) break;
    if (n >= LIMITS.maxPdfStreams) { budget.trip('pdf-stream-count', `More than ${LIMITS.maxPdfStreams} streams in the PDF; the rest were not read.`); break; }
    n++;
    const objStart = Math.max(0, s.lastIndexOf('obj', m.index));
    const dict = decodePdfNames(s.slice(Math.max(objStart, m.index - 2500), m.index));
    const objNum = Number(/(\d{1,8})\s+\d{1,5}\s+$/.exec(s.slice(Math.max(0, objStart - 24), objStart))?.[1] ?? NaN);
    const declared = /\/Length\s+(\d{1,9})(?!\s+\d+\s+R)/.exec(dict);
    const exact = declared ? Number(declared[1]) : NaN;
    let data = raw.subarray(start, Number.isFinite(exact) && start + exact <= end ? start + exact : Math.min(end, start + MAX_STREAM_OUT * 2));
    if (/\/FlateDecode|\/Fl\b/.test(dict)) {
      if (budget.bytes >= LIMITS.maxTotalBytes) { budget.trip('total-bytes', `More than ${Math.round(LIMITS.maxTotalBytes / 1048576)} MB would be extracted in total.`); env.notOpened(entry, 'the total extraction limit was reached before every stream was read'); break; }
      const cap = Math.min(MAX_STREAM_OUT, LIMITS.maxTotalBytes - budget.bytes);
      let r = await inflate(data, 'deflate', cap);
      // without a usable /Length the data runs to "endstream", which includes the end-of-line before it
      if (!r.ok && data.length > 1 && (data[data.length - 1] === 10 || data[data.length - 1] === 13)) r = await inflate(data.subarray(0, data[data.length - 2] === 13 ? data.length - 2 : data.length - 1), 'deflate', cap);
      if (!r.ok) { failed++; continue; }
      budget.bytes += r.bytes.length;
      if (r.truncated) budget.trip('pdf-stream-bytes', `A PDF stream was cut at ${Math.round(MAX_STREAM_OUT / 1048576)} MB.`);
      data = r.bytes;
    } else if (/\/Filter\b/.test(dict)) { if (!IMAGE_FILTER.test(dict)) otherFilter++; continue; } // LZW, ASCII85, RunLength…: not decoded here
    total += data.length;
    if (/\/EmbeddedFile\b/.test(dict)) {
      if (embedded >= LIMITS.maxPdfEmbedded) { budget.trip('pdf-embedded', `More than ${LIMITS.maxPdfEmbedded} embedded files in the PDF; the rest were not opened.`); continue; }
      embedded++;
      env.addFact({ id: 'pdf-embedded-file', entry, detail: `embedded file ${embedded}: ${data.length} bytes` });
      await env.child(`pdf-embedded-${embedded}.bin`, data, 'file embedded in the PDF');
      continue;
    }
    const text = latin1(data);
    if (/\/ObjStm\b/.test(dict)) objText.push(text);
    if (Number.isFinite(objNum) && text.length < 200_000) objStreams.set(objNum, text);
    if (/\bT[jJ]\b/.test(text) && /\bBT\b/.test(text)) pageText.push(pdfStreamText(text));
  }
  if (failed) env.notOpened(entry, `${failed} compressed stream(s) could not be inflated (damaged or encrypted)`);
  if (otherFilter) env.notOpened(entry, `${otherFilter} stream(s) use a filter that is not decoded here (LZW, ASCII85 or similar)`);
  const all = decodePdfNames(objText.join('\n'));

  /* links, submit-form targets, JavaScript */
  let uris = 0;
  for (const m of all.matchAll(/\/URI\s*(?=[(<])/g)) {
    const i = m.index + m[0].length;
    let u: string | null = null;
    if (all[i] === '(') u = literalAt(all, i);
    else { const h = /^<([0-9A-Fa-f\s]{4,4000})>/.exec(all.slice(i, i + 4100)); if (h) u = hexString(h[1]); }
    if (u && /^https?:\/\//i.test(u)) { env.addUrl({ raw: u, kind: 'pdf-action', entry }); uris++; }
    if (uris >= LIMITS.maxPdfLinks) { budget.trip('pdf-links', `More than ${LIMITS.maxPdfLinks} link actions in the PDF; the rest were not read.`); break; }
  }
  if (uris) env.addFact({ id: 'pdf-uri', entry, detail: `${uris} link action(s)` });
  let submit = 0;
  for (const m of all.matchAll(/\/SubmitForm\b/g)) {
    submit++;
    const ctx = all.slice(m.index, m.index + 800);
    const fi = ctx.search(/\/F\s*\(/);
    const u = fi >= 0 ? literalAt(ctx, ctx.indexOf('(', fi)) : null;
    if (u && /^https?:/i.test(u)) env.addUrl({ raw: u, kind: 'form-action', entry });
    if (submit >= LIMITS.maxPdfSubmits) { budget.trip('pdf-submits', `More than ${LIMITS.maxPdfSubmits} submit-form actions in the PDF; the rest were not read.`); break; }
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
    if (js.length >= LIMITS.maxPdfScripts) { budget.trip('pdf-scripts', `More than ${LIMITS.maxPdfScripts} scripts in the PDF; the rest were not read.`); break; }
  }
  if (js.length) { env.addFact({ id: 'pdf-javascript', entry, detail: `${js.length} script(s)` }); env.addText(`${entry} › JavaScript`, 'script', js.join('\n/* — */\n')); }
  let launches = 0;
  for (const m of all.matchAll(/\/S\s*\/Launch\b|\/Launch\s*<</g)) {
    const seg = all.slice(m.index, m.index + 500);
    const fi = seg.search(/\/(?:F|Win)\b[^(]{0,80}\(|\/F\s*\(/);
    const cmd = fi >= 0 ? literalAt(seg, seg.indexOf('(', fi), 300) : null;
    env.addFact({ id: 'pdf-launch', entry, detail: cmd ?? 'target not read' });
    if (++launches >= 10) break;
  }

  const text = pageText.join('\n').trim();
  if (text) env.addText(entry, 'text', text);
}
