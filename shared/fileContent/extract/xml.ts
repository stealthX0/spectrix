/**
 * Linear-time XML helpers (no DOM, no regex over nested content). Part names and values are untrusted; malformed or
 * truncated XML yields less text, never an exception or a slow scan.
 */
import { decodeEntities, parseAttrs, stripTags } from '../../phishing/html';

/** Calls fn(inner, attrs) for each <tag …>…</tag> (or self-closing tag) in document order, up to `cap`. True when capped. */
export function eachElement(xml: string, tag: string, cap: number, fn: (inner: string, attrs: Record<string, string>) => void): boolean {
  const open = `<${tag}`;
  const close = `</${tag}>`;
  let i = 0;
  let n = 0;
  for (;;) {
    i = xml.indexOf(open, i);
    if (i < 0) return false;
    const next = xml.charCodeAt(i + open.length);
    // the tag name must end here: <w:t> and <w:t …> match, <w:tbl> does not
    if (!(next === 62 || next === 32 || next === 47 || next === 9 || next === 10 || next === 13)) { i += open.length; continue; }
    const gt = xml.indexOf('>', i);
    if (gt < 0) return false;
    if (gt - i > 4000) { i = gt + 1; continue; }
    if (++n > cap) return true;
    const attrs = parseAttrs(xml.slice(i + open.length, xml[gt - 1] === '/' ? gt - 1 : gt));
    if (xml[gt - 1] === '/') { fn('', attrs); i = gt + 1; continue; }
    const end = xml.indexOf(close, gt);
    if (end < 0) { fn(xml.slice(gt + 1, gt + 1 + 4000), attrs); return false; } // unclosed: take a bounded slice and stop
    fn(xml.slice(gt + 1, end), attrs);
    i = end + close.length;
  }
}

/** Readable text of an XML part: paragraph closers become newlines, tags are dropped, entities decoded. */
export function xmlText(xml: string, paragraphTags: string[]): string {
  let s = xml;
  for (const t of paragraphTags) s = s.split(`</${t}>`).join('\n');
  s = s.split('<w:tab/>').join('\t').split('<w:br/>').join('\n');
  return decodeEntities(stripTags(s)).replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
}

/** XML with the given elements removed (their text must not leak into the document text). */
export function withoutElements(xml: string, tag: string): string {
  const open = `<${tag}`;
  const close = `</${tag}>`;
  let out = '';
  let i = 0;
  for (;;) {
    const a = xml.indexOf(open, i);
    if (a < 0) return out + xml.slice(i);
    const nextCh = xml.charCodeAt(a + open.length);
    if (!(nextCh === 62 || nextCh === 32 || nextCh === 47)) { out += xml.slice(i, a + open.length); i = a + open.length; continue; }
    const b = xml.indexOf(close, a);
    if (b < 0) return out + xml.slice(i, a);
    out += xml.slice(i, a);
    i = b + close.length;
  }
}
